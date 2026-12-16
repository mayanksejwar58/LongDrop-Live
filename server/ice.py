
"""WebRTC ICE configuration with Metered Open Relay support."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import time
from urllib.parse import urlencode
from urllib.request import Request, urlopen

logger = logging.getLogger(__name__)

STUN_URLS = [
    "stun:stun.l.google.com:19302",
    "stun:stun.cloudflare.com:3478",
]

# Cache temporary TURN credentials in memory for five minutes.
_CACHE = {"expires": 0.0, "servers": None}


def get_metered_turn_servers() -> list[dict]:
    app_name = os.getenv("METERED_APP_NAME", "").strip()
    api_key = os.getenv("METERED_API_KEY", "").strip()

    if not app_name or not api_key:
        return []

    if _CACHE["servers"] and time.time() < _CACHE["expires"]:
        return _CACHE["servers"]

    endpoint = (
        f"https://{app_name}.metered.live/api/v1/turn/credentials?"
        + urlencode({"apiKey": api_key})
    )

    request = Request(
        endpoint,
        headers={"Accept": "application/json"},
    )

    try:
        with urlopen(request, timeout=10) as response:
            data = json.loads(response.read().decode("utf-8"))

        if isinstance(data, dict):
            data = data.get("iceServers", [])

        if not isinstance(data, list):
            raise ValueError("Metered returned an invalid ICE server list")

        servers = [
            item for item in data
            if isinstance(item, dict)
            and item.get("urls")
        ]

        if not any(
            any(
                url.startswith(("turn:", "turns:"))
                for url in (
                    item["urls"]
                    if isinstance(item["urls"], list)
                    else [item["urls"]]
                )
            )
            for item in servers
        ):
            raise ValueError("Metered response contains no TURN server")

        _CACHE["servers"] = servers
        _CACHE["expires"] = time.time() + 300

        logger.info("Metered TURN credentials loaded successfully.")
        return servers

    except Exception:
        logger.exception("Could not retrieve Metered TURN credentials.")
        return []


def ice_servers() -> list[dict]:
    servers = [{"urls": url} for url in STUN_URLS]

    # Preferred: Metered Open Relay with temporary API credentials.
    metered = get_metered_turn_servers()

    if metered:
        servers.extend(metered)
        return servers

    # Alternative: manually supplied TURN username/password.
    raw_urls = os.getenv("TURN_URL", "").strip()

    if not raw_urls:
        logger.warning("No TURN server configured. STUN only.")
        return servers

    urls = [
        item.strip()
        for item in raw_urls.split(",")
        if item.strip()
    ]

    username = os.getenv("TURN_USERNAME", "").strip()
    password = os.getenv("TURN_PASSWORD", "")

    if username and password:
        servers.append({
            "urls": urls,
            "username": username,
            "credential": password,
            "credentialType": "password",
        })
        return servers

    # Alternative: coturn REST API authentication.
    shared_secret = os.getenv("TURN_SECRET", "")

    if shared_secret:
        username = str(int(time.time()) + 6 * 60 * 60)
        digest = hmac.new(
            shared_secret.encode(),
            username.encode(),
            hashlib.sha1,
        ).digest()

        servers.append({
            "urls": urls,
            "username": username,
            "credential": base64.b64encode(digest).decode("ascii"),
            "credentialType": "password",
        })

    return servers
