"""Криптографиялық қорғау модулі.

* Ed25519 — пакет манифестіне цифрлық қолтаңба қою (түпнұсқалық пен тұтастық);
* SHA-256 — пакет мазмұнының хэші;
* HMAC-SHA256 — көлік агентінің API сұраныстарын аутентификациялау;
* HKDF + AES-256-GCM — пакетті әр көлікке жеке кілтпен шифрлап жеткізу.
"""
import base64
import hashlib
import hmac
import json
import os
import time

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from flask import current_app

PRIVATE_KEY_FILE = "signing_ed25519.pem"
PUBLIC_KEY_FILE = "signing_ed25519.pub.pem"


# ------------------------------------------------------------------ Ed25519 кілттері

def _key_paths():
    kd = current_app.config["KEY_DIR"]
    return os.path.join(kd, PRIVATE_KEY_FILE), os.path.join(kd, PUBLIC_KEY_FILE)


def ensure_signing_key():
    priv_path, pub_path = _key_paths()
    if os.path.exists(priv_path):
        return
    generate_signing_key()


def generate_signing_key():
    priv_path, pub_path = _key_paths()
    key = Ed25519PrivateKey.generate()
    with open(priv_path, "wb") as fh:
        fh.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ))
    with open(pub_path, "wb") as fh:
        fh.write(key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass


def load_private_key() -> Ed25519PrivateKey:
    priv_path, _ = _key_paths()
    with open(priv_path, "rb") as fh:
        return serialization.load_pem_private_key(fh.read(), password=None)


def public_key_pem() -> str:
    _, pub_path = _key_paths()
    with open(pub_path, encoding="ascii") as fh:
        return fh.read()


def key_id(pem: str | None = None) -> str:
    """Ашық кілттің қысқа идентификаторы (SHA-256 алғашқы 16 hex)."""
    pem = pem or public_key_pem()
    return hashlib.sha256(pem.encode()).hexdigest()[:16]


# ------------------------------------------------------------------ манифест

def canonical_json(obj) -> bytes:
    """Қолтаңба үшін детерминистік JSON (кілттер сұрыпталған, бос орынсыз)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sign_manifest(manifest: dict) -> str:
    sig = load_private_key().sign(canonical_json(manifest))
    return base64.b64encode(sig).decode()


def verify_manifest(manifest: dict, signature_b64: str, public_pem: str) -> bool:
    pub: Ed25519PublicKey = serialization.load_pem_public_key(public_pem.encode())
    try:
        pub.verify(base64.b64decode(signature_b64), canonical_json(manifest))
        return True
    except Exception:
        return False


# ------------------------------------------------------------------ HMAC аутентификация

def request_signature(secret_hex: str, vin: str, timestamp: str, nonce: str, body: bytes) -> str:
    msg = b"\n".join([vin.encode(), timestamp.encode(), nonce.encode(), hashlib.sha256(body).hexdigest().encode()])
    return hmac.new(bytes.fromhex(secret_hex), msg, hashlib.sha256).hexdigest()


def check_request_signature(secret_hex, vin, timestamp, nonce, body, signature, window) -> tuple[bool, str]:
    try:
        ts = int(timestamp)
    except (TypeError, ValueError):
        return False, "timestamp қате"
    if abs(time.time() - ts) > window:
        return False, "сұраныс ескірген (replay қорғанысы)"
    expected = request_signature(secret_hex, vin, timestamp, nonce, body)
    if not hmac.compare_digest(expected, signature or ""):
        return False, "HMAC қолтаңбасы сәйкес емес"
    return True, "ok"


# ------------------------------------------------------------------ пакетті шифрлау

def derive_transport_key(secret_hex: str, package_sha256: str) -> bytes:
    hkdf = HKDF(algorithm=hashes.SHA256(), length=32, salt=bytes.fromhex(package_sha256),
                info=b"locota-transport-v1")
    return hkdf.derive(bytes.fromhex(secret_hex))


def encrypt_payload(secret_hex: str, package_sha256: str, data: bytes, aad: bytes) -> tuple[str, str]:
    key = derive_transport_key(secret_hex, package_sha256)
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, data, aad)
    return base64.b64encode(nonce).decode(), base64.b64encode(ct).decode()


def decrypt_payload(secret_hex: str, package_sha256: str, nonce_b64: str, ct_b64: str, aad: bytes) -> bytes:
    key = derive_transport_key(secret_hex, package_sha256)
    return AESGCM(key).decrypt(base64.b64decode(nonce_b64), base64.b64decode(ct_b64), aad)
