"""Tailscale API access using an OAuth client."""

from typing import Any, Dict

import httpx

from .config import get_settings

API_BASE_URL = "https://api.tailscale.com/api/v2"


def get_tailscale_devices(
    client_id: str,
    client_secret: str,
    tailnet: str = "-",
) -> Dict[str, Any]:
    """Fetch devices from a tailnet using the configured OAuth client."""
    if not client_id or not client_secret:
        raise ValueError("Tailscale OAuth client ID and secret are required")

    with httpx.Client(timeout=15) as client:
        token = client.post(API_BASE_URL + "/oauth/token", data={
            "client_id": client_id,
            "client_secret": client_secret,
            "grant_type": "client_credentials",
        })
        token.raise_for_status()
        access_token = token.json().get("access_token")
        if not access_token:
            raise ValueError("Tailscale OAuth response did not contain an access token")

        response = client.get(
            "%s/tailnet/%s/devices" % (API_BASE_URL, tailnet),
            headers={"Authorization": "Bearer " + access_token},
        )
        response.raise_for_status()
        return response.json()


def get_tailscale_device_info(
    device_id: str,
) -> Dict[str, Any]:
    """Find a device by stable node ID using the OAuth device list."""
    settings = get_settings()
    payload = get_tailscale_devices(
        settings.ts_oauth_client_id,
        settings.ts_oauth_client_secret,
        settings.ts_api_tailnet,
    )
    for device in payload.get("devices") or []:
        if device.get("nodeId") == device_id:
            return device
    raise LookupError("Tailscale device was not found: %s" % device_id)
