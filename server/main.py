"""LongDrop Live signaling server.

It forwards short WebRTC setup messages only. File bytes and encryption keys
travel directly between browsers (or through a TURN relay), never through this
Python process.
"""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from .ice import ice_servers
from .rooms import RoomError, RoomManager

STATIC = Path(__file__).resolve().parent.parent / "static"
MAX_MESSAGE = 64 * 1024
MAX_MESSAGES_PER_SOCKET = 10_000

app = FastAPI(title="LongDrop Live", docs_url=None, redoc_url=None, openapi_url=None)
rooms = RoomManager()


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; connect-src 'self' ws: wss:; "
        "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    return response


@app.get("/config")
def config():
    return {"iceServers": ice_servers()}


@app.get("/health")
def health():
    return {"status": "ok", "service": "LongDrop Live signaling", "file_storage": False}


@app.get("/")
def home():
    return FileResponse(STATIC / "index.html")


async def send(socket: WebSocket | None, message: dict) -> None:
    if socket is None:
        return
    try:
        await socket.send_json(message)
    except (RuntimeError, WebSocketDisconnect):
        pass


@app.websocket("/ws")
async def signaling(socket: WebSocket):
    await socket.accept()
    room_id = role = None
    try:
        for _ in range(MAX_MESSAGES_PER_SOCKET):
            text = await socket.receive_text()
            if len(text) > MAX_MESSAGE:
                await send(socket, {"type": "error", "message": "Signaling message too large"})
                break
            try:
                message = json.loads(text)
            except json.JSONDecodeError:
                await send(socket, {"type": "error", "message": "Invalid signaling JSON"})
                break
            if not isinstance(message, dict):
                await send(socket, {"type": "error", "message": "Invalid signaling message"})
                break

            kind = message.get("type")
            if kind == "join" and role is None:
                wanted_room = str(message.get("room", ""))
                wanted_role = message.get("role")
                try:
                    rooms.join(wanted_room, wanted_role, socket)
                except RoomError as error:
                    await send(socket, {"type": "error", "message": str(error)})
                    continue
                room_id, role = wanted_room, wanted_role
                if role == "receiver":
                    await send(rooms.peer(room_id, role), {"type": "peer-joined"})
                    await send(socket, {"type": "joined", "role": "receiver"})
                else:
                    await send(socket, {"type": "joined", "role": "sender"})

            elif kind == "redeem" and role == "sender":
                try:
                    rooms.redeem(room_id, socket)
                except RoomError as error:
                    await send(socket, {"type": "error", "message": str(error)})
                else:
                    await send(socket, {"type": "redeemed", "one_time": True})
                    await send(rooms.peer(room_id, role), {"type": "link-consumed"})
            elif kind == "redeem":
                await send(socket, {"type": "error", "message": "Only the sender may redeem after authenticating the receiver's encrypted Accept message"})

            elif kind == "signal" and role:
                await send(rooms.peer(room_id, role), {"type": "signal", "data": message.get("data")})
            elif kind == "integrity-failure" and role:
                # This is a peer-reported UI alert, not a server-side cryptographic verdict.
                await send(rooms.peer(room_id, role), {
                    "type": "integrity-failure",
                    "message": "The other device reported a failed cryptographic integrity check.",
                })
            elif kind == "leave" and role:
                redeemed = rooms.is_redeemed(room_id)
                await send(rooms.leave(room_id, role), {"type": "peer-left", "redeemed": redeemed})
                room_id = role = None
                await send(socket, {"type": "left"})
            else:
                await send(socket, {"type": "error", "message": "Message not allowed in this room state"})
        await socket.close()
    except WebSocketDisconnect:
        pass
    finally:
        if room_id and role:
            redeemed = rooms.is_redeemed(room_id)
            other = rooms.leave(room_id, role)
            await send(other, {"type": "peer-left", "redeemed": redeemed})


app.mount("/static", StaticFiles(directory=STATIC), name="static")
