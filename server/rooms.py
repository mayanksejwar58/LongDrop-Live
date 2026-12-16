"""In-memory, single-recipient transfer invitations.

The room server stores only signaling sockets and lifecycle flags. It never
receives the file, file chunks, encryption secret, AES keys, SHA-256 digests,
or HMAC keys.
"""
from __future__ import annotations

import re
import time
from typing import Any

ROOM_ID = re.compile(r"^[A-Za-z0-9_-]{22}$")  # 128-bit random ID, base64url
ROLES = ("sender", "receiver")


class RoomError(Exception):
    """A transfer invitation or room operation is invalid."""


class RoomManager:
    def __init__(self, max_rooms: int = 1000, ttl_seconds: int = 2 * 60 * 60):
        self.rooms: dict[str, dict[str, Any]] = {}
        self.max_rooms = max_rooms
        self.ttl_seconds = ttl_seconds

    def _purge_expired(self) -> None:
        now = time.monotonic()
        expired = [room_id for room_id, room in self.rooms.items()
                   if room["expires_at"] <= now]
        for room_id in expired:
            del self.rooms[room_id]

    def join(self, room_id: str, role: str, socket: Any) -> None:
        self._purge_expired()
        if not ROOM_ID.fullmatch(room_id or "") or role not in ROLES:
            raise RoomError("Invalid transfer link")

        room = self.rooms.get(room_id)
        if role == "sender":
            if room:
                if room["redeemed"]:
                    raise RoomError("This one-time transfer link has already been used")
                raise RoomError("Transfer room already exists")
            if len(self.rooms) >= self.max_rooms:
                raise RoomError("Signaling server is busy; try again later")
            self.rooms[room_id] = {
                "sender": socket,
                "receiver": None,
                "redeemed": False,
                "expires_at": time.monotonic() + self.ttl_seconds,
            }
            return

        if not room:
            raise RoomError("Sender is offline or the transfer link has expired")
        if room["redeemed"]:
            raise RoomError("This one-time transfer link has already been redeemed")
        if room["sender"] is None:
            raise RoomError("Sender is offline or the transfer link has expired")
        if room["receiver"] is not None:
            raise RoomError("Another receiver is already viewing this transfer")
        room["receiver"] = socket

    def redeem(self, room_id: str, socket: Any) -> None:
        """Atomically consume the link after the sender authenticates Accept.

        The receiver's Accept first travels over the encrypted DataChannel. The
        sender only calls redeem() after HMAC and AES-GCM verification succeeds.
        RoomManager then performs a synchronous check-and-set on the event loop.
        """
        self._purge_expired()
        room = self.rooms.get(room_id)
        if not room or room.get("sender") is not socket:
            raise RoomError("Only the active sender can redeem this transfer")
        if room["receiver"] is None:
            raise RoomError("A receiver must be connected before redemption")
        if room["redeemed"]:
            raise RoomError("This one-time transfer link has already been redeemed")
        room["redeemed"] = True

    def peer(self, room_id: str, role: str):
        """Return the other participant's WebSocket, if one is connected."""
        self._purge_expired()
        room = self.rooms.get(room_id)
        if not room:
            return None
        other = "receiver" if role == "sender" else "sender"
        return room.get(other)

    def is_redeemed(self, room_id: str) -> bool:
        self._purge_expired()
        room = self.rooms.get(room_id)
        return bool(room and room["redeemed"])

    def leave(self, room_id: str, role: str):
        """Detach a socket; preserve a redeemed room as a used-link tombstone."""
        self._purge_expired()
        room = self.rooms.get(room_id)
        if not room:
            return None
        other_role = "receiver" if role == "sender" else "sender"
        other = room.get(other_role)
        room[role] = None

        if role == "sender" and not room["redeemed"]:
            # An unused invitation dies if its sender goes offline.
            del self.rooms[room_id]
        elif role == "sender" and room["redeemed"]:
            # Keep a tombstone so a copied link cannot be redeemed again.
            room["receiver"] = None
        elif role == "receiver" and not room["redeemed"]:
            # A receiver may close the preview before accepting; allow retry.
            room["receiver"] = None
        # If a redeemed receiver leaves, the room remains consumed until TTL.
        return other
