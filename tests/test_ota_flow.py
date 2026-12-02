"""Толық OTA сценарийі: пакет → науқан → көлік агенті → орнату / қабылдамау."""
import json
import time

from agent.vehicle_agent import DEMO_SECRET, VehicleAgent
from app import db, localization, security

VIN = "LVVDB21B5PD000101"


def _prepare(app):
    with app.app_context():
        localization.auto_translate(1, "kk")
        # аудармашы глоссарийде жоқ жолдарды толтырды және бәрі бекітілді деп есептейміз
        manual = {"light.ambient": "Салон жарығы", "lock.child": "Балалар құлпы",
                  "warn.service": "ТҚ еске салу", "climate.outside_temp": "Сырттағы темп."}
        for key, text in manual.items():
            db.execute("UPDATE translations SET text=? WHERE lang='kk' AND string_id=(SELECT id FROM strings WHERE firmware_id=1 AND key=?)",
                       (text, key))
        db.execute("UPDATE translations SET status='approved' WHERE lang='kk'")
        pkg_id = localization.build_package(1, "kk", 2)
        cid = db.execute("INSERT INTO campaigns (name, package_id, status, created_at) VALUES ('test', ?, 'active', ?)",
                         (pkg_id, db.now_iso()))
        vid = db.query("SELECT id FROM vehicles WHERE vin=?", (VIN,), one=True)["id"]
        db.execute("INSERT INTO campaign_targets (campaign_id, vehicle_id, status) VALUES (?, ?, 'pending')", (cid, vid))
        return security.public_key_pem().encode(), vid


def test_successful_install(app, client, tmp_path):
    pem, vid = _prepare(app)
    agent = VehicleAgent("", VIN, DEMO_SECRET, pem, str(tmp_path / "agent"), http=client)
    assert agent.run_once() == "installed"
    assert agent.state["ecus"]["CHERY-T7P-IVI-A2"]["language"] == "kk"
    assert agent.state["ecus"]["CHERY-T7P-IVI-A2"]["active_slot"] == "B"
    with app.app_context():
        row = db.query("SELECT language, sw_version FROM vehicle_ecus WHERE vehicle_id=? AND ecu_id=1", (vid,), one=True)
        assert row["language"] == "kk" and row["sw_version"] == "2.4.0"
    assert agent.run_once() == "no_update"


def test_tampered_package_rejected(app, client, tmp_path):
    pem, _ = _prepare(app)
    agent = VehicleAgent("", VIN, DEMO_SECRET, pem, str(tmp_path / "agent"), http=client)
    assert agent.run_once(tamper=True) == "failed"
    assert agent.state["ecus"]["CHERY-T7P-IVI-A2"]["language"] == "zh"


def test_selftest_failure_rolls_back(app, client, tmp_path):
    pem, _ = _prepare(app)
    agent = VehicleAgent("", VIN, DEMO_SECRET, pem, str(tmp_path / "agent"), http=client)
    assert agent.run_once(fail_selftest=True) == "rolled_back"
    assert agent.state["ecus"]["CHERY-T7P-IVI-A2"]["active_slot"] == "A"


def test_wrong_public_key_rejected(app, client, tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    _prepare(app)
    fake = Ed25519PrivateKey.generate().public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    agent = VehicleAgent("", VIN, DEMO_SECRET, fake, str(tmp_path / "agent"), http=client)
    assert agent.run_once() == "failed"


def test_api_rejects_bad_hmac_and_replay(app, client):
    _prepare(app)
    body = json.dumps({"ecus": []}).encode()
    ts = str(int(time.time()))
    headers = {"X-VIN": VIN, "X-Timestamp": ts, "X-Nonce": "a" * 32, "X-Signature": "00" * 32,
               "Content-Type": "application/json"}
    assert client.post("/api/v1/check-update", data=body, headers=headers).status_code == 401
    headers["X-Signature"] = security.request_signature(DEMO_SECRET, VIN, ts, "a" * 32, body)
    assert client.post("/api/v1/check-update", data=body, headers=headers).status_code == 200
    assert client.post("/api/v1/check-update", data=body, headers=headers).status_code == 401  # replay


def test_web_requires_login_and_role(client):
    from tests.conftest import csrf, login
    assert client.get("/").status_code == 302
    login(client, "translator", "tr123")
    assert client.get("/audit").status_code == 302          # аудармашыға аудит жабық
    token = csrf(client)
    r = client.post("/firmware/1/build/ru", data={"csrf": token})
    assert r.status_code == 302                              # рұқсат жоқ → бақылау тақтасына
    assert client.post("/firmware/1/build/ru", data={}).status_code == 400  # CSRF жоқ
