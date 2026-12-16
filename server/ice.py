"""ICE configuration for WebRTC.

STUN helps peers discover candidate addresses. STUN is not a relay and cannot
solve every carrier-grade NAT/firewall combination. Configure TURN for reliable
mobile/cross-network connectivity.

Supported environment variables:
  TURN_URL       comma-separated URLs, e.g. turn:turn.example.com:3478?transport=udp,turns:turn.example.com:5349?transport=tcp
  TURN_USERNAME  static TURN username (use with TURN_PASSWORD)
  TURN_PASSWORD  static TURN password (use with TURN_USERNAME)
  TURN_SECRET    coturn use-auth-secret shared secret (alternative to static credentials)
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import time


STUN_URLS = [
    "stun:stun.l.google.com:19302",
    "stun:stun.cloudflare.com:3478",
]


def ice_servers() -> list[dict]:
    servers: list[dict] = [{"urls": url} for url in STUN_URLS]
    raw_urls = os.getenv("TURN_URL", "").strip()
    if not raw_urls:
        return servers

    urls = [item.strip() for item in raw_urls.split(",") if item.strip()]
    if not urls:
        return servers

    static_username = os.getenv("TURN_USERNAME", "").strip()
    static_password = os.getenv("TURN_PASSWORD", "")
    if static_username and static_password:
        servers.append({
            "urls": urls,
            "username": static_username,
            "credential": static_password,
            "credentialType": "password",
        })
        return servers

    shared_secret = os.getenv("TURN_SECRET", "")
    if shared_secret:
        # coturn REST authentication: username is an expiry timestamp and
        # credential is Base64(HMAC-SHA1(shared_secret, username)). This SHA-1
        # format is required by coturn's REST credential scheme; LongDrop data
        # frames still use HMAC-SHA-256.
        username = str(int(time.time()) + 6 * 60 * 60)
        digest = hmac.new(shared_secret.encode(), username.encode(), hashlib.sha1).digest()
        servers.append({
            "urls": urls,
            "username": username,
            "credential": base64.b64encode(digest).decode("ascii"),
            "credentialType": "password",
        })

    return servers
