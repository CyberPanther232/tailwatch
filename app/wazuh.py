"""Forward normalised command events to Wazuh.

Every command becomes one flat JSON object with a fixed set of keys (see
``build_event``). Two outputs, either or both:

* a JSON-lines file, tailed by a Wazuh agent (``<log_format>json</log_format>``)
* the same JSON lines over UDP or TCP to a Wazuh manager with a ``<remote>`` syslog listener
"""

import json
import logging
import socket
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Optional, Tuple

from .config import Settings
from .db import Command, Recording

log = logging.getLogger(__name__)

INTEGRATION = "tailwatch"
MAX_COMMAND_LEN = 8000

# How long a resolved syslog address is reused before it is looked up again.
# Without this the UDP path resolved the host on every single event, so a slow
# or broken resolver stalled the whole ingest loop.
RESOLVE_TTL_SECONDS = 300

DNS_HINT = (
    "Check that the host resolves from inside the audit container "
    "(docker compose exec audit getent hosts %s), or set WAZUH_SYSLOG_HOST to "
    "the manager's Tailscale IP (100.x.y.z), which needs no DNS at all."
)


def _iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (dt.microsecond // 1000)


def build_event(rec: Recording, cmd: Command, names: Optional[Dict[str, str]] = None) -> dict:
    return {
        "integration": INTEGRATION,
        "event_type": "ssh_command",
        "event_time": _iso(cmd.executed_at),
        "session_id": rec.id,
        "connection_id": rec.connection_id or "",
        "src_node": rec.src_node or "",
        "src_user": rec.src_user or "",
        "src_tags": rec.src_tags or "",
        "dst_node": (names or {}).get(rec.dst_node_id or "", ""),
        "dst_node_id": rec.dst_node_id or "",
        "ssh_user": rec.ssh_user or "",
        "local_user": rec.local_user or "",
        "command_seq": cmd.seq,
        "command": cmd.command[:MAX_COMMAND_LEN],
        "capture_method": cmd.method,
        "recording": rec.path,
    }


class WazuhForwarder:
    def __init__(self, settings: Settings) -> None:
        self.path: Optional[Path] = Path(settings.wazuh_log_path) if settings.wazuh_log_path else None
        self.syslog_host = settings.wazuh_syslog_host
        self.syslog_port = settings.wazuh_syslog_port
        self.syslog_tcp = settings.wazuh_syslog_protocol.lower() == "tcp"
        self._sock: Optional[socket.socket] = None
        self._addr: Optional[Tuple[int, tuple]] = None  # (family, sockaddr)
        self._addr_expires = 0.0
        self._lock = threading.Lock()
        # Why the last send failed, for the Wazuh page. None once one succeeds.
        self.last_error: Optional[str] = None
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)

    @property
    def enabled(self) -> bool:
        return bool(self.path or self.syslog_host)

    def send(self, event: dict) -> bool:
        """Returns False if a configured output failed, so the caller retries later."""
        line = json.dumps(event, separators=(",", ":"), ensure_ascii=False)
        with self._lock:
            try:
                # Syslog first: it is the output that can fail (name resolution,
                # network). Writing the file first would append the same event
                # again on every retry while syslog is down.
                if self.syslog_host:
                    self._send_syslog(line)
                if self.path:
                    with open(self.path, "a", encoding="utf-8") as f:
                        f.write(line + "\n")
            except socket.gaierror as exc:
                # gaierror is an OSError, so it has to be caught before the
                # generic branch to report a name lookup as what it is.
                self._fail("Cannot resolve the Wazuh syslog host \"%s\": %s. %s"
                           % (self.syslog_host, exc, DNS_HINT % self.syslog_host))
                return False
            except OSError as exc:
                self._fail("Wazuh forwarding failed: %s" % exc)
                return False
        self.last_error = None
        return True

    def resolve(self) -> Tuple[int, tuple]:
        """Resolve the syslog host, reusing a recent answer. Raises socket.gaierror."""
        now = time.monotonic()
        if self._addr is not None and now < self._addr_expires:
            return self._addr
        kind = socket.SOCK_STREAM if self.syslog_tcp else socket.SOCK_DGRAM
        infos = socket.getaddrinfo(self.syslog_host, self.syslog_port, type=kind)
        # IPv4 first: the setup this app documents allow-lists the manager's
        # IPv4 Tailscale address (100.x.y.z) in <allowed-ips>, so an IPv6
        # source would be dropped by the manager. IPv6 is still used when the
        # host has no A record.
        infos.sort(key=lambda i: i[0] != socket.AF_INET)
        family, _, _, _, sockaddr = infos[0]
        self._addr = (family, sockaddr)
        self._addr_expires = now + RESOLVE_TTL_SECONDS
        return self._addr

    def resolved_address(self) -> Optional[str]:
        """The address syslog is currently being sent to, if one is cached.

        Deliberately does not resolve: this is read by the Wazuh page, and a
        lookup there would block the request for the resolver timeout in
        exactly the case the page exists to diagnose. "Send a test event"
        populates it.
        """
        return self._addr[1][0] if self._addr else None

    def _send_syslog(self, line: str) -> None:
        # The bare JSON object, with no syslog priority, timestamp or program
        # name in front. Wazuh's JSON decoder only runs on a log that starts
        # with "{"; behind a syslog header nothing decodes it and no rule fires.
        msg = line.encode("utf-8")
        family, sockaddr = self.resolve()
        if self._sock is None:
            self._sock = socket.create_connection(sockaddr[:2], timeout=5) \
                if self.syslog_tcp else socket.socket(family, socket.SOCK_DGRAM)
        if self.syslog_tcp:
            self._sock.sendall(msg + b"\n")
        else:
            # Send to the address resolved above, never to the hostname: a
            # hostname here makes sendto() do a fresh lookup for every event.
            self._sock.sendto(msg, sockaddr)

    def _fail(self, message: str) -> None:
        self.last_error = message
        log.warning("%s", message)
        self._close()

    def _close(self) -> None:
        # Drop the cached address too, so a host whose address changed (or came
        # back) is picked up on the next attempt instead of after the TTL.
        self._addr = None
        self._addr_expires = 0.0
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
