"""STUN and TURN settings that the browser asks for before connecting."""
import base64
import hashlib
import hmac
import os
import time


def ice_servers() -> list[dict]:
    servers = [{"urls": "stun:stun.l.google.com:19302"}]
    url, secret = os.getenv("TURN_URL"), os.getenv("TURN_SECRET")
    if url and secret:
        # coturn "use-auth-secret": a temporary password that expires in 6 hours
        username = str(int(time.time()) + 6 * 3600)
        # coturn's TURN REST API uses HMAC-SHA1 for its time-limited credential
        # format. LongDrop application data frames use HMAC-SHA-256 in browser crypto.js.
        digest = hmac.new(secret.encode(), username.encode(), hashlib.sha1).digest()
        servers.append({
            "urls": url.split(","),
            "username": username,
            "credential": base64.b64encode(digest).decode(),
        })
    return servers
