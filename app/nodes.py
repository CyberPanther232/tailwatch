"""Names for destination nodes.

A recording only identifies the SSH server by its Tailscale stable node ID (the
directory tsrecorder files it under). Names come from two places:

* ``NODE_NAMES`` - a manual ``id=name,id=name`` list; always wins.
* the Tailscale API, when ``TS_OAUTH_CLIENT_ID`` / ``TS_OAUTH_CLIENT_SECRET`` are
  set (an OAuth client with read access to devices). Device names are cached
  in the database; the API is queried only when a recorded node ID is unresolved.
"""

import json
import logging
import time
from typing import Dict, List, Optional

from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import Settings
from .db import Node, Recording, SessionLocal, utcnow
from .tailscale import get_tailscale_devices

log = logging.getLogger(__name__)

REFRESH_SECONDS = 600


def parse_static(value: str) -> Dict[str, str]:
    names = {}
    for item in value.split(","):
        node_id, sep, name = item.partition("=")
        if sep and node_id.strip() and name.strip():
            names[node_id.strip()] = name.strip()
    return names


def parse_devices(payload: dict) -> Dict[str, str]:
    """Map stable node ID -> hostname from a /devices API response."""
    names = {}
    for device in payload.get("devices") or []:
        node_id = device.get("nodeId")
        hostname = device.get("hostname") or (device.get("name") or "").split(".")[0]
        if node_id and hostname:
            names[node_id] = hostname
    return names


class NodeDirectory:
    def __init__(self, settings: Settings) -> None:
        self.static = parse_static(settings.node_names)
        self.client_id = settings.ts_oauth_client_id
        self.client_secret = settings.ts_oauth_client_secret
        self.tailnet = settings.ts_api_tailnet or "-"
        self._next_refresh = 0.0

    @property
    def api_enabled(self) -> bool:
        return bool(self.client_id and self.client_secret)

    def unresolved_ids(self, db: Session, limit: Optional[int] = None) -> List[str]:
        """Recorded destination node IDs that have no name yet."""
        stmt = (
            select(Recording.dst_node_id)
            .where(
                Recording.dst_node_id.is_not(None),
                ~Recording.dst_node_id.in_(select(Node.node_id)),
                ~Recording.dst_node_id.in_(list(self.static)),
            )
            .distinct()
        )
        if limit:
            stmt = stmt.limit(limit)
        return list(db.scalars(stmt))

    def fetch_device_information(self) -> int:
        """Fetch every device from the Tailscale API and cache its full details. Returns the count."""
        self._next_refresh = time.monotonic() + REFRESH_SECONDS
        payload = get_tailscale_devices(self.client_id, self.client_secret, self.tailnet)
        devices = [d for d in payload.get("devices") or [] if d.get("nodeId")]
        with SessionLocal() as db:
            for device in devices:
                hostname = device.get("hostname") or (device.get("name") or "").split(".")[0] or device["nodeId"]
                db.merge(Node(
                    node_id=device["nodeId"],
                    hostname=hostname,
                    name=hostname,
                    details=json.dumps(device, sort_keys=True),
                    updated_at=utcnow(),
                ))
            db.commit()
        log.info("Refreshed details for %d devices from the Tailscale API", len(devices))
        return len(devices)

    def refresh_if_due(self) -> None:
        if not self.api_enabled or time.monotonic() < self._next_refresh:
            return
        with SessionLocal() as db:
            if not self.unresolved_ids(db, limit=1):
                return
        try:
            self.fetch_device_information()
        except Exception as exc:
            log.warning("Could not refresh node names from the Tailscale API: %s", exc)

    def force_refresh(self) -> int:
        """Refresh device names now, ignoring the schedule. Raises on failure."""
        if not self.api_enabled:
            raise ValueError("The Tailscale API is not configured (TS_OAUTH_CLIENT_ID / TS_OAUTH_CLIENT_SECRET)")
        return self.fetch_device_information()

    def names(self, db: Session) -> Dict[str, str]:
        names = {n.node_id: n.hostname or n.name for n in db.scalars(select(Node))}
        names.update(self.static)
        return names

    def device_ids(self, db: Session) -> Dict[str, str]:
        """Every node ID the app knows about: cached devices and recorded destinations. Maps ID -> name."""
        ids = {n.node_id for n in db.scalars(select(Node))}
        ids.update(db.scalars(select(Recording.dst_node_id).where(Recording.dst_node_id.is_not(None)).distinct()))
        ids.update(self.static)
        names = self.names(db)
        return {node_id: names.get(node_id, "") for node_id in sorted(ids)}

    def get_device(self, db: Session, device_id: str) -> Optional[Node]:
        """The cached device for a node ID, or None if the API has not returned it."""
        if not device_id:
            return None
        return db.scalar(select(Node).where(Node.node_id == device_id))
