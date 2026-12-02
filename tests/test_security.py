"""Криптографиялық функциялардың тесттері."""
import time

from app import security


def test_manifest_signature_valid_and_tamper_detected(app):
    with app.app_context():
        m = {"package_version": "2.4.0-kk.1", "sha256": "ab" * 32, "size": 10}
        sig = security.sign_manifest(m)
        pem = security.public_key_pem()
        assert security.verify_manifest(m, sig, pem)
        m2 = dict(m, size=11)
        assert not security.verify_manifest(m2, sig, pem)


def test_hmac_request_signature_and_replay_window():
    secret = "11" * 32
    ts = str(int(time.time()))
    sig = security.request_signature(secret, "VIN", ts, "n" * 32, b"{}")
    ok, _ = security.check_request_signature(secret, "VIN", ts, "n" * 32, b"{}", sig, 300)
    assert ok
    ok, _ = security.check_request_signature(secret, "VIN", ts, "n" * 32, b"{ }", sig, 300)
    assert not ok
    old = str(int(time.time()) - 1000)
    sig_old = security.request_signature(secret, "VIN", old, "n" * 32, b"{}")
    ok, reason = security.check_request_signature(secret, "VIN", old, "n" * 32, b"{}", sig_old, 300)
    assert not ok and "ескірген" in reason


def test_payload_encryption_roundtrip_and_wrong_key():
    secret = "22" * 32
    digest = "33" * 32
    nonce, ct = security.encrypt_payload(secret, digest, b"payload", b"aad")
    assert security.decrypt_payload(secret, digest, nonce, ct, b"aad") == b"payload"
    try:
        security.decrypt_payload("44" * 32, digest, nonce, ct, b"aad")
        assert False, "басқа кілтпен ашылмауы керек"
    except Exception:
        pass
