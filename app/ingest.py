"""Watch the tsrecorder output directory and turn recordings into command rows.

tsrecorder writes ``<dst>/<stable-node-id-of-ssh-server>/<timestamp>.cast`` and
appends to the file while the session is live, so files are read incrementally:
each scan picks up where the previous one stopped.
"""

import logging
import os
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set

from sqlalchemy import select

from .castparser import CastParser, ParsedCommand
from .config import Settings
from .db import Command, Recording, SessionLocal, utcnow
from .nodes import NodeDirectory
from .wazuh import WazuhForwarder, build_event

log = logging.getLogger(__name__)

IDLE_EVICT_SECONDS = 3600


@dataclass
class _FileState:
    offset: int = 0
    parser: Optional[CastParser] = None
    recording_id: Optional[int] = None
    next_seq: int = 0
    touched: float = field(default_factory=time.monotonic)


class Ingestor:
    def __init__(self, settings: Settings, forwarder: WazuhForwarder, nodes: NodeDirectory) -> None:
        self.nodes = nodes
        self.root = Path(settings.recordings_dir)
        self.forwarder = forwarder
        self._files: Dict[str, _FileState] = {}
        self._warned: Set[str] = set()
        # The background loop and the settings page may both scan; serialise them.
        self._scan_lock = threading.Lock()

    def scan_once(self) -> None:
        with self._scan_lock:
            self._scan()

    def _scan(self) -> None:
        self.nodes.refresh_if_due()
        if self.root.is_dir():
            for d in [self.root] + [p for p in self.root.iterdir() if p.is_dir()] if os.access(self.root, os.R_OK | os.X_OK) else [self.root]:
                if not os.access(d, os.R_OK | os.X_OK):
                    self._warn_once(str(d), "Cannot list %s as uid %d: permission denied" % (d, os.getuid()))
            for path in sorted(self.root.rglob("*.cast")):
                try:
                    self._process(path)
                except PermissionError:
                    self._warn_once(str(path), "Cannot read %s as uid %d: permission denied "
                                    "(see 'Permission denied' in the README)" % (path, os.getuid()))
                except Exception:
                    log.exception("Failed to ingest %s", path)
        self._forward_pending()
        # Drop terminal state of sessions that have gone quiet; if such a file
        # grows again it is re-parsed from the start and de-duplicated by seq.
        cutoff = time.monotonic() - IDLE_EVICT_SECONDS
        for st in self._files.values():
            if st.parser is not None and st.touched < cutoff:
                st.parser = None

    def _warn_once(self, key: str, message: str) -> None:
        if key not in self._warned:
            self._warned.add(key)
            log.warning(message)

    def _process(self, path: Path) -> None:
        key = str(path.relative_to(self.root))
        size = path.stat().st_size
        st = self._files.get(key)

        with SessionLocal() as db:
            if st is None:
                st = self._files[key] = _FileState()
                rec = db.scalar(select(Recording).where(Recording.path == key))
                if rec is not None:
                    st.recording_id, st.next_seq = rec.id, rec.command_count
                    if rec.parsed_bytes == size:  # fully ingested by an earlier run
                        st.offset = size
                        return
            if size == st.offset:
                return
            if st.parser is None or size < st.offset:
                st.parser, st.offset = CastParser(), 0

            parsed: List[ParsedCommand] = []
            with open(path, "rb") as f:
                f.seek(st.offset)
                for raw in f:
                    if not raw.endswith(b"\n"):  # line still being written
                        break
                    st.offset += len(raw)
                    parsed.extend(st.parser.feed_line(raw.decode("utf-8", "replace")))
            st.touched = time.monotonic()

            header = st.parser.header
            if header is None:
                return
            started = datetime.fromtimestamp(header.get("timestamp") or 0, timezone.utc).replace(tzinfo=None)

            rec = db.get(Recording, st.recording_id) if st.recording_id else None
            if rec is None:
                rec = Recording(
                    path=key,
                    connection_id=header.get("connectionID"),
                    started_at=started,
                    last_activity_at=started,
                    src_node=header.get("srcNode"),
                    src_user=header.get("srcNodeUser"),
                    src_tags=",".join(header.get("srcNodeTags") or []) or None,
                    dst_node_id=path.parent.name if path.parent != self.root else None,
                    ssh_user=header.get("sshUser"),
                    local_user=header.get("localUser"),
                )
                db.add(rec)
                db.flush()
                st.recording_id = rec.id

            for cmd in parsed:
                if cmd.seq < st.next_seq:  # already stored by an earlier run
                    continue
                db.add(Command(
                    recording_id=rec.id,
                    seq=cmd.seq,
                    executed_at=started + timedelta(seconds=cmd.offset),
                    offset=cmd.offset,
                    command=cmd.command,
                    method=cmd.method,
                ))
                st.next_seq = cmd.seq + 1
            rec.command_count = st.next_seq
            rec.parsed_bytes = st.offset
            rec.last_activity_at = started + timedelta(seconds=st.parser.last_offset)
            db.commit()

    def _forward_pending(self) -> None:
        if not self.forwarder.enabled:
            return
        with SessionLocal() as db:
            names = self.nodes.names(db)
            rows = db.execute(
                select(Command, Recording)
                .join(Recording, Command.recording_id == Recording.id)
                .where(Command.forwarded_at.is_(None))
                .order_by(Command.id)
                .limit(2000)
            ).all()
            for cmd, rec in rows:
                if not self.forwarder.send(build_event(rec, cmd, names)):
                    break
                cmd.forwarded_at = utcnow()
            db.commit()
