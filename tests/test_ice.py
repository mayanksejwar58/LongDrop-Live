from server.ice import ice_servers


def test_ice_config_contains_multiple_stun_servers(monkeypatch):
    monkeypatch.delenv("TURN_URL", raising=False)
    servers = ice_servers()
    assert any(item["urls"].startswith("stun:") for item in servers)
    assert len(servers) >= 2


def test_static_turn_credentials_are_included(monkeypatch):
    monkeypatch.setenv("TURN_URL", "turn:turn.example.test:3478,turns:turn.example.test:5349")
    monkeypatch.setenv("TURN_USERNAME", "longdrop-user")
    monkeypatch.setenv("TURN_PASSWORD", "longdrop-password")
    monkeypatch.delenv("TURN_SECRET", raising=False)
    turn = ice_servers()[-1]
    assert turn["urls"] == ["turn:turn.example.test:3478", "turns:turn.example.test:5349"]
    assert turn["username"] == "longdrop-user"
    assert turn["credential"] == "longdrop-password"


def test_coturn_shared_secret_credentials_are_generated(monkeypatch):
    monkeypatch.setenv("TURN_URL", "turn:turn.example.test:3478")
    monkeypatch.setenv("TURN_SECRET", "shared-secret")
    monkeypatch.delenv("TURN_USERNAME", raising=False)
    monkeypatch.delenv("TURN_PASSWORD", raising=False)
    turn = ice_servers()[-1]
    assert turn["username"].isdigit()
    assert turn["credential"]
