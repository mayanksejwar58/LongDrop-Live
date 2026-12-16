import pytest
from fastapi.testclient import TestClient

from server.main import app, rooms

client = TestClient(app)
ROOM = "A" * 22


@pytest.fixture(autouse=True)
def empty_rooms():
    rooms.rooms.clear()


def join(ws, role, room=ROOM):
    ws.send_json({"type": "join", "room": room, "role": role})


def test_home_and_static_frontend_are_served():
    home = client.get("/")
    assert home.status_code == 200
    assert "LongDrop" in home.text
    js = client.get("/static/js/crypto.js")
    assert js.status_code == 200
    assert "HMAC" in js.text



def test_learning_and_connection_test_pages_are_served():
    crypto_lab = client.get("/static/crypto-test.html")
    peer_lab = client.get("/static/peer-test.html")
    assert crypto_lab.status_code == 200
    assert "Cryptography" in crypto_lab.text or "crypto-test" in crypto_lab.text
    assert peer_lab.status_code == 200
    assert "peer-test.js" in peer_lab.text

def test_config_has_stun():
    assert client.get("/config").json()["iceServers"][0]["urls"].startswith("stun:")


def test_health_does_not_claim_file_storage():
    result = client.get("/health").json()
    assert result["status"] == "ok"
    assert result["file_storage"] is False


def test_turn_credentials_appear_when_configured(monkeypatch):
    monkeypatch.setenv("TURN_URL", "turn:example.org:3478")
    monkeypatch.setenv("TURN_SECRET", "test-secret")
    servers = client.get("/config").json()["iceServers"]
    turn = next(item for item in servers if "username" in item)
    assert turn["username"].isdigit() and turn["credential"]


def test_messages_are_relayed_both_ways():
    with client.websocket_connect("/ws") as sender:
        join(sender, "sender")
        assert sender.receive_json() == {"type": "joined", "role": "sender"}
        with client.websocket_connect("/ws") as receiver:
            join(receiver, "receiver")
            assert sender.receive_json() == {"type": "peer-joined"}
            assert receiver.receive_json() == {"type": "joined", "role": "receiver"}
            sender.send_json({"type": "signal", "data": {"x": 1}})
            assert receiver.receive_json()["data"] == {"x": 1}
            receiver.send_json({"type": "signal", "data": {"y": 2}})
            assert sender.receive_json()["data"] == {"y": 2}
        assert sender.receive_json() == {"type": "peer-left", "redeemed": False}


def test_receiver_needs_an_online_sender():
    with client.websocket_connect("/ws") as receiver:
        join(receiver, "receiver")
        assert receiver.receive_json()["type"] == "error"


def test_only_one_active_receiver_before_redemption():
    with client.websocket_connect("/ws") as sender, client.websocket_connect("/ws") as r1:
        join(sender, "sender")
        assert sender.receive_json()["type"] == "joined"
        join(r1, "receiver")
        assert sender.receive_json()["type"] == "peer-joined"
        assert r1.receive_json()["type"] == "joined"
        with client.websocket_connect("/ws") as r2:
            join(r2, "receiver")
            assert "already viewing" in r2.receive_json()["message"]


def test_link_is_consumed_once_on_explicit_redemption():
    with client.websocket_connect("/ws") as sender, client.websocket_connect("/ws") as receiver:
        join(sender, "sender")
        assert sender.receive_json()["type"] == "joined"
        sender.send_json({"type": "redeem"})
        assert "receiver must be connected" in sender.receive_json()["message"]
        join(receiver, "receiver")
        assert sender.receive_json()["type"] == "peer-joined"
        assert receiver.receive_json()["type"] == "joined"

        # The receiver cannot consume the room with an unauthenticated signaling message.
        receiver.send_json({"type": "redeem"})
        assert "Only the sender" in receiver.receive_json()["message"]

        # The sender redeems only after its encrypted DataChannel has authenticated Accept.
        sender.send_json({"type": "redeem"})
        assert sender.receive_json() == {"type": "redeemed", "one_time": True}
        assert receiver.receive_json() == {"type": "link-consumed"}

        with client.websocket_connect("/ws") as second_receiver:
            join(second_receiver, "receiver")
            message = second_receiver.receive_json()
            assert "already been redeemed" in message["message"]


def test_unredeemed_preview_can_disconnect_and_retry():
    with client.websocket_connect("/ws") as sender:
        join(sender, "sender")
        assert sender.receive_json()["type"] == "joined"
        with client.websocket_connect("/ws") as first_receiver:
            join(first_receiver, "receiver")
            assert sender.receive_json()["type"] == "peer-joined"
            assert first_receiver.receive_json()["type"] == "joined"
        assert sender.receive_json() == {"type": "peer-left", "redeemed": False}
        with client.websocket_connect("/ws") as retry_receiver:
            join(retry_receiver, "receiver")
            assert sender.receive_json()["type"] == "peer-joined"
            assert retry_receiver.receive_json()["type"] == "joined"


def test_redeemed_link_remains_used_after_both_devices_disconnect():
    with client.websocket_connect("/ws") as sender:
        join(sender, "sender")
        assert sender.receive_json()["type"] == "joined"
        with client.websocket_connect("/ws") as receiver:
            join(receiver, "receiver")
            assert sender.receive_json()["type"] == "peer-joined"
            assert receiver.receive_json()["type"] == "joined"
            sender.send_json({"type": "redeem"})
            assert sender.receive_json()["type"] == "redeemed"
            assert receiver.receive_json()["type"] == "link-consumed"
        assert sender.receive_json() == {"type": "peer-left", "redeemed": True}
    # Sender is now offline, but the tombstone still refuses the copied link.
    with client.websocket_connect("/ws") as second_receiver:
        join(second_receiver, "receiver")
        assert "already been redeemed" in second_receiver.receive_json()["message"]


def test_bad_room_id_is_refused():
    with client.websocket_connect("/ws") as sender:
        join(sender, "sender", room="short")
        assert sender.receive_json()["type"] == "error"
