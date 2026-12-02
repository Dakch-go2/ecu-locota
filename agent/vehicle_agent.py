"""Көліктегі OTA-агенттің симуляторы.

Нақты көлікте бұл модуль T-Box немесе IVI блогында жұмыс істейді.
Мұнда ол компьютерде іске қосылып, ЭБА күйін JSON файлында сақтайды.

Іске қосу мысалы:
    python agent/vehicle_agent.py --vin LVVDB21B5PD000101
    python agent/vehicle_agent.py --vin LVVDB21B5PD000101 --tamper        # бұзылған пакет
    python agent/vehicle_agent.py --vin LVVDB21B5PD000101 --fail-selftest # rollback
"""
import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import secrets
import shutil
import sys
import time
import zipfile
from datetime import datetime, timezone

import requests
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
DEMO_SECRET = "9f1c2a7e5b3d4c6a8e0f1b2d3c4a5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d"


class OTAError(Exception):
    pass


def log(step, msg, ok=True):
    mark = "✔" if ok else "✖"
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {mark} {step:<14} {msg}")


# ------------------------------------------------------------------ криптография (сервермен бірдей)

def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def verify_signature(manifest, signature_b64, public_pem: bytes) -> bool:
    pub = serialization.load_pem_public_key(public_pem)
    try:
        pub.verify(base64.b64decode(signature_b64), canonical_json(manifest))
        return True
    except Exception:
        return False


def decrypt(secret_hex, sha256_hex, nonce_b64, ct_b64, aad) -> bytes:
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=bytes.fromhex(sha256_hex),
               info=b"locota-transport-v1").derive(bytes.fromhex(secret_hex))
    return AESGCM(key).decrypt(base64.b64decode(nonce_b64), base64.b64decode(ct_b64), aad)


def parse_version(v):
    return tuple(int(p) if p.isdigit() else 0 for p in v.split("-")[0].split("."))


# ------------------------------------------------------------------ агент

class VehicleAgent:
    def __init__(self, server, vin, secret, public_pem, workdir, http=None):
        self.server = server.rstrip("/")
        self.vin = vin
        self.secret = secret
        self.public_pem = public_pem
        self.workdir = workdir
        self.http = http or requests.Session()
        os.makedirs(workdir, exist_ok=True)
        self.state_path = os.path.join(workdir, "ecu_state.json")
        self.state = self._load_state()

    # --- күй
    def _load_state(self):
        if os.path.exists(self.state_path):
            with open(self.state_path, encoding="utf-8") as fh:
                return json.load(fh)
        return {"vin": self.vin, "ecus": {
            "CHERY-T7P-IVI-A2": {"sw_version": "2.3.0", "language": "zh", "active_slot": "A", "package": None},
            "CHERY-T7P-ICM-B1": {"sw_version": "1.4.2", "language": "zh", "active_slot": "A", "package": None},
        }}

    def _save_state(self):
        with open(self.state_path, "w", encoding="utf-8") as fh:
            json.dump(self.state, fh, ensure_ascii=False, indent=2)

    # --- қол қойылған HTTP сұраныс
    def _post(self, path, payload):
        body = json.dumps(payload).encode()
        ts = str(int(time.time()))
        nonce = secrets.token_hex(16)
        msg = b"\n".join([self.vin.encode(), ts.encode(), nonce.encode(), hashlib.sha256(body).hexdigest().encode()])
        sig = hmac.new(bytes.fromhex(self.secret), msg, hashlib.sha256).hexdigest()
        headers = {"Content-Type": "application/json", "X-VIN": self.vin, "X-Timestamp": ts,
                   "X-Nonce": nonce, "X-Signature": sig}
        r = self.http.post(self.server + path, data=body, headers=headers)
        data = r.get_json() if hasattr(r, "get_json") else r.json()
        if r.status_code != 200:
            raise OTAError(f"сервер {r.status_code}: {data}")
        return data

    def report(self, target_id, status, message, ecu=None):
        try:
            self._post("/api/v1/report", {"target_id": target_id, "status": status, "message": message, "ecu": ecu})
        except OTAError as exc:
            log("report", str(exc), ok=False)

    # --- негізгі цикл
    def run_once(self, tamper=False, fail_selftest=False) -> str:
        ecus = [{"hw_id": k, "sw_version": v["sw_version"], "language": v["language"]}
                for k, v in self.state["ecus"].items()]
        log("check", f"VIN {self.vin}: {len(ecus)} блок туралы мәлімет жіберілді")
        offer = self._post("/api/v1/check-update", {"ecus": ecus})
        if not offer.get("update"):
            log("check", "Жаңарту жоқ")
            return "no_update"

        manifest, signature, target_id = offer["manifest"], offer["signature"], offer["target_id"]
        log("offer", f"Пакет {manifest['package_version']} ({manifest['ecu_hw_id']}), {manifest['size']} байт")

        try:
            # 1. Манифест қолтаңбасы
            if not verify_signature(manifest, signature, self.public_pem):
                raise OTAError("Ed25519 қолтаңбасы жарамсыз — пакет қабылданбады")
            log("signature", f"Ed25519 қолтаңбасы жарамды (key_id={manifest['key_id']})")

            # 2. Сәйкестік, мерзім, anti-rollback
            ecu = self.state["ecus"].get(manifest["ecu_hw_id"])
            if ecu is None:
                raise OTAError("Бұл көлікте мұндай блок жоқ")
            if datetime.fromisoformat(manifest["expires_at"]) < datetime.now(timezone.utc):
                raise OTAError("Пакеттің жарамдылық мерзімі өткен")
            if parse_version(manifest["firmware_version"]) < parse_version(ecu["sw_version"]):
                raise OTAError("Anti-rollback: ескі нұсқа")
            log("policy", "HW ID, мерзім және нұсқа тексерілді")

            # 3. Жүктеу және дешифрлау
            enc = self._post(f"/api/v1/download/{target_id}", {})
            aad = f"{self.vin}|{manifest['package_uuid']}".encode()
            data = decrypt(self.secret, manifest["sha256"], enc["nonce"], enc["ciphertext"], aad)
            log("download", f"AES-256-GCM дешифрланды, {len(data)} байт")
            if tamper:
                data = bytearray(data); data[len(data) // 2] ^= 0xFF; data = bytes(data)
                log("tamper", "ДЕМО: пакеттің бір байты әдейі бұзылды", ok=False)

            # 4. Хэш
            digest = hashlib.sha256(data).hexdigest()
            if digest != manifest["sha256"] or len(data) != manifest["size"]:
                raise OTAError("SHA-256 сәйкес емес — пакет өзгертілген")
            log("hash", f"SHA-256 сәйкес: {digest[:24]}…")
        except OTAError as exc:
            log("verify", str(exc), ok=False)
            self.report(target_id, "failed", str(exc))
            return "failed"
        except Exception as exc:  # noqa: BLE001 — дешифрлау т.б. қателер
            log("verify", f"Қате: {exc.__class__.__name__}", ok=False)
            self.report(target_id, "failed", f"verify error: {exc.__class__.__name__}")
            return "failed"

        # 5. A/B орнату
        hw = manifest["ecu_hw_id"]
        ecu = self.state["ecus"][hw]
        active = ecu["active_slot"]
        inactive = "B" if active == "A" else "A"
        slot_dir = os.path.join(self.workdir, hw, f"slot_{inactive}")
        shutil.rmtree(slot_dir, ignore_errors=True)
        os.makedirs(slot_dir)
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            for name in zf.namelist():
                if name.startswith("/") or ".." in name:
                    raise OTAError("Пакетте рұқсатсыз жол бар")
            zf.extractall(slot_dir)
        log("install", f"Пакет белсенді емес {inactive} слотына жазылды (белсенді: {active})")

        # 6. Өзін-өзі тексеру
        try:
            with open(os.path.join(slot_dir, "res", f"strings_{manifest['lang']}.json"), encoding="utf-8") as fh:
                strings = json.load(fh)
            if fail_selftest or not strings:
                raise OTAError("self-test: интерфейс ресурстары жүктелмеді")
            log("self-test", f"{len(strings)} жол жүктелді, мысалы: «{strings.get('sys.update', next(iter(strings.values())))}»")
        except (OTAError, OSError, ValueError) as exc:
            shutil.rmtree(slot_dir, ignore_errors=True)
            log("rollback", f"{exc} → {active} слотында қалды", ok=False)
            self.report(target_id, "rolled_back", str(exc))
            return "rolled_back"

        # 7. Слотты ауыстыру және есеп беру
        ecu.update(active_slot=inactive, language=manifest["lang"],
                   sw_version=manifest["firmware_version"], package=manifest["package_version"])
        self._save_state()
        log("switch", f"Белсенді слот: {inactive}. Интерфейс тілі: {manifest['lang']}")
        self.report(target_id, "installed", f"slot {inactive} OK",
                    {"hw_id": hw, "sw_version": manifest["firmware_version"], "language": manifest["lang"]})
        log("report", "Серверге «installed» күйі жіберілді")
        return "installed"


def main(argv=None):
    ap = argparse.ArgumentParser(description="ECU LocOTA көлік агентінің симуляторы")
    ap.add_argument("--server", default="http://127.0.0.1:5000")
    ap.add_argument("--vin", default="LVVDB21B5PD000101")
    ap.add_argument("--secret", default=DEMO_SECRET, help="көліктің құпия кілті (hex)")
    ap.add_argument("--pubkey", default=os.path.join(HERE, "..", "instance", "keys", "signing_ed25519.pub.pem"),
                    help="сервердің ашық кілті (зауытта орнатылады)")
    ap.add_argument("--workdir", default=None)
    ap.add_argument("--tamper", action="store_true", help="бұзылған пакетті имитациялау")
    ap.add_argument("--fail-selftest", action="store_true", help="сәтсіз орнатуды имитациялау (rollback)")
    args = ap.parse_args(argv)

    with open(args.pubkey, "rb") as fh:
        pem = fh.read()
    workdir = args.workdir or os.path.join(HERE, "state", args.vin)
    agent = VehicleAgent(args.server, args.vin, args.secret, pem, workdir)
    try:
        result = agent.run_once(tamper=args.tamper, fail_selftest=args.fail_selftest)
    except (OTAError, requests.RequestException) as exc:
        log("error", str(exc), ok=False)
        return 1
    print(f"Нәтиже: {result}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
