"""Көлік агентіне арналған REST API (OTA).

Әр сұраныс HMAC-SHA256 арқылы қол қойылады:
    X-VIN, X-Timestamp, X-Nonce, X-Signature
"""
import functools
import json
import time

from flask import Blueprint, current_app, g, jsonify, request

from . import db, security

bp = Blueprint("api", __name__, url_prefix="/api/v1")


def parse_version(v: str) -> tuple:
    parts = []
    for p in v.split("-")[0].split("."):
        parts.append(int(p) if p.isdigit() else 0)
    return tuple(parts)


def vehicle_auth(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        vin = request.headers.get("X-VIN", "")
        ts = request.headers.get("X-Timestamp", "")
        nonce = request.headers.get("X-Nonce", "")
        sig = request.headers.get("X-Signature", "")
        vehicle = db.query("SELECT * FROM vehicles WHERE vin=?", (vin,), one=True)
        if vehicle is None:
            db.audit(f"vin:{vin or '?'}", "api.reject", "белгісіз VIN")
            return jsonify(error="unknown vehicle"), 401
        ok, reason = security.check_request_signature(
            vehicle["device_secret"], vin, ts, nonce, request.get_data(), sig,
            current_app.config["API_TIME_WINDOW"])
        if not ok:
            db.audit(f"vin:{vin}", "api.reject", reason)
            return jsonify(error=reason), 401
        if len(nonce) < 16:
            return jsonify(error="nonce too short"), 400
        try:
            db.execute("INSERT INTO used_nonces (nonce, ts) VALUES (?, ?)", (nonce, int(time.time())))
        except Exception:  # noqa: BLE001 — қайталанған nonce
            db.audit(f"vin:{vin}", "api.reject", "nonce қайталанды (replay)")
            return jsonify(error="replayed request"), 401
        db.execute("DELETE FROM used_nonces WHERE ts < ?", (int(time.time()) - 3600,))
        db.execute("UPDATE vehicles SET last_seen=? WHERE id=?", (db.now_iso(), vehicle["id"]))
        g.vehicle = vehicle
        return view(*args, **kwargs)
    return wrapped


@bp.route("/public-key")
def public_key():
    return jsonify(key_id=security.key_id(), pem=security.public_key_pem())


@bp.route("/check-update", methods=["POST"])
@vehicle_auth
def check_update():
    body = request.get_json(silent=True) or {}
    reported = {e.get("hw_id"): e for e in body.get("ecus", []) if isinstance(e, dict)}

    rows = db.query(
        "SELECT t.id AS target_id, t.status AS t_status, p.*, e.hw_id, e.id AS ecu_id, f.version AS fw_version "
        "FROM campaign_targets t JOIN campaigns c ON c.id=t.campaign_id JOIN packages p ON p.id=c.package_id "
        "JOIN firmware f ON f.id=p.firmware_id JOIN ecus e ON e.id=f.ecu_id "
        "WHERE t.vehicle_id=? AND c.status='active' AND t.status IN ('pending','offered','downloaded','failed') "
        "ORDER BY t.id", (g.vehicle["id"],))

    for r in rows:
        state = reported.get(r["hw_id"])
        if state is None:
            continue  # көлікте бұл блок жоқ
        # anti-rollback: ескі БЖ-ға арналған пакетті ұсынбаймыз
        if parse_version(r["fw_version"]) < parse_version(state.get("sw_version", "0")):
            db.execute("UPDATE campaign_targets SET status='failed', message=?, updated_at=? WHERE id=?",
                       ("Нұсқа ескі (anti-rollback)", db.now_iso(), r["target_id"]))
            continue
        db.execute("UPDATE campaign_targets SET status='offered', updated_at=? WHERE id=?",
                   (db.now_iso(), r["target_id"]))
        db.audit(f"vin:{g.vehicle['vin']}", "ota.offer", f"target={r['target_id']} {r['package_version']}")
        return jsonify(update=True, target_id=r["target_id"],
                       manifest=json.loads(r["manifest"]), signature=r["signature"])
    return jsonify(update=False)


@bp.route("/download/<int:target_id>", methods=["POST"])
@vehicle_auth
def download(target_id):
    r = db.query(
        "SELECT t.*, p.path, p.sha256, p.manifest FROM campaign_targets t JOIN campaigns c ON c.id=t.campaign_id "
        "JOIN packages p ON p.id=c.package_id WHERE t.id=? AND t.vehicle_id=? AND c.status='active'",
        (target_id, g.vehicle["id"]), one=True)
    if r is None:
        return jsonify(error="not found"), 404
    with open(r["path"], "rb") as fh:
        data = fh.read()
    manifest = json.loads(r["manifest"])
    aad = f"{g.vehicle['vin']}|{manifest['package_uuid']}".encode()
    nonce, ct = security.encrypt_payload(g.vehicle["device_secret"], r["sha256"], data, aad)
    db.execute("UPDATE campaign_targets SET status='downloaded', updated_at=? WHERE id=?", (db.now_iso(), target_id))
    db.audit(f"vin:{g.vehicle['vin']}", "ota.download", f"target={target_id}, {len(data)} байт (AES-256-GCM)")
    return jsonify(nonce=nonce, ciphertext=ct, alg="AES-256-GCM/HKDF-SHA256")


@bp.route("/report", methods=["POST"])
@vehicle_auth
def report():
    body = request.get_json(silent=True) or {}
    status = body.get("status")
    if status not in ("installed", "failed", "rolled_back"):
        return jsonify(error="bad status"), 400
    t = db.query("SELECT * FROM campaign_targets WHERE id=? AND vehicle_id=?",
                 (int(body.get("target_id", 0)), g.vehicle["id"]), one=True)
    if t is None:
        return jsonify(error="not found"), 404
    db.execute("UPDATE campaign_targets SET status=?, message=?, updated_at=? WHERE id=?",
               (status, str(body.get("message", ""))[:500], db.now_iso(), t["id"]))
    ecu = body.get("ecu") or {}
    if status == "installed" and ecu.get("hw_id"):
        e = db.query("SELECT id FROM ecus WHERE hw_id=?", (ecu["hw_id"],), one=True)
        if e:
            db.execute("UPDATE vehicle_ecus SET sw_version=?, language=? WHERE vehicle_id=? AND ecu_id=?",
                       (ecu.get("sw_version", ""), ecu.get("language", ""), g.vehicle["id"], e["id"]))
    db.audit(f"vin:{g.vehicle['vin']}", f"ota.{status}", f"target={t['id']} {body.get('message', '')}")
    return jsonify(ok=True)
