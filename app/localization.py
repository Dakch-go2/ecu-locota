"""Жергіліктендіру модулі: ресурстарды импорттау, автоаударма,
валидация (ұзындық, шрифт), қолтаңбаланған пакет жинау."""
import io
import json
import os
import uuid
import zipfile
from datetime import datetime, timedelta, timezone

from flask import current_app

from . import db, glossary, security


class LocalizationError(Exception):
    pass


# ------------------------------------------------------------------ импорт

def import_resource(data: dict, ecu_id: int, version: str, filename: str, user_id: int | None) -> int:
    """ЭБА-ның қытайша жол ресурстарын (JSON) жүйеге жүктеу."""
    if not isinstance(data, dict) or "strings" not in data:
        raise LocalizationError("Файл құрылымы қате: 'strings' өрісі жоқ")
    items = data["strings"]
    if not items:
        raise LocalizationError("Ресурс файлында жолдар жоқ")

    ecu = db.query("SELECT * FROM ecus WHERE id=?", (ecu_id,), one=True)
    if ecu is None:
        raise LocalizationError("ЭБА табылмады")
    if data.get("ecu_hw_id") and data["ecu_hw_id"] != ecu["hw_id"]:
        raise LocalizationError(
            f"Файл басқа блокқа арналған: {data['ecu_hw_id']} ≠ {ecu['hw_id']}")

    fw_id = db.execute(
        "INSERT INTO firmware (ecu_id, version, source_lang, filename, uploaded_by, created_at) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (ecu_id, version, data.get("source_lang", "zh"), filename, user_id, db.now_iso()),
    )
    conn = db.get_db()
    seen = set()
    for item in items:
        key, text = item.get("key"), item.get("text")
        if not key or text is None or key in seen:
            continue
        seen.add(key)
        conn.execute(
            "INSERT INTO strings (firmware_id, key, source_text, max_len) VALUES (?, ?, ?, ?)",
            (fw_id, key, text, int(item.get("max_len") or ecu["default_max_len"])),
        )
    conn.commit()
    db.audit("system" if user_id is None else f"user:{user_id}", "firmware.import",
             f"{filename}: {len(seen)} жол, ЭБА {ecu['hw_id']}, нұсқа {version}")
    return fw_id


# ------------------------------------------------------------------ аударма

def ensure_rows(fw_id: int, lang: str):
    conn = db.get_db()
    conn.execute(
        "INSERT OR IGNORE INTO translations (string_id, lang, text, status) "
        "SELECT id, ?, '', 'new' FROM strings WHERE firmware_id=?",
        (lang, fw_id),
    )
    conn.commit()


def auto_translate(fw_id: int, lang: str) -> int:
    """Глоссарий бойынша автоаударма. Тек бос (new) жолдарды толтырады."""
    ensure_rows(fw_id, lang)
    rows = db.query(
        "SELECT t.id, s.source_text FROM translations t JOIN strings s ON s.id=t.string_id "
        "WHERE s.firmware_id=? AND t.lang=? AND t.status='new'",
        (fw_id, lang),
    )
    conn = db.get_db()
    n = 0
    for r in rows:
        tr = glossary.lookup(r["source_text"], lang)
        if tr:
            conn.execute("UPDATE translations SET text=?, status='auto', updated_at=? WHERE id=?",
                         (tr, db.now_iso(), r["id"]))
            n += 1
    conn.commit()
    return n


def translation_rows(fw_id: int, lang: str):
    ensure_rows(fw_id, lang)
    fw = db.query("SELECT f.*, e.charset FROM firmware f JOIN ecus e ON e.id=f.ecu_id WHERE f.id=?",
                  (fw_id,), one=True)
    rows = db.query(
        "SELECT s.id AS string_id, s.key, s.source_text, s.max_len, t.id AS tid, t.text, t.status "
        "FROM strings s JOIN translations t ON t.string_id=s.id AND t.lang=? "
        "WHERE s.firmware_id=? ORDER BY s.key",
        (lang, fw_id),
    )
    result = []
    for r in rows:
        d = dict(r)
        d["issues"] = validate_text(d["text"], d["max_len"], fw["charset"])
        result.append(d)
    return result


def validate_text(text: str, max_len: int, charset: str) -> list[str]:
    issues = []
    if not text:
        return ["аударылмаған"]
    if len(text) > max_len:
        issues.append(f"ұзындығы {len(text)} > {max_len} (экранға сыймайды)")
    has_cyr = any("Ѐ" <= ch <= "ӿ" for ch in text)
    if has_cyr and "cyrillic" not in charset:
        issues.append("ЭБА шрифтінде кириллица жоқ")
    if any(ch in glossary.KAZAKH_SPECIFIC for ch in text) and "kk" not in charset:
        issues.append("шрифтте қазақ әріптері (ә, ғ, қ, ң, ө, ұ, ү, һ, і) жоқ")
    return issues


def progress(fw_id: int, lang: str) -> dict:
    ensure_rows(fw_id, lang)
    rows = db.query(
        "SELECT t.status, COUNT(*) c FROM translations t JOIN strings s ON s.id=t.string_id "
        "WHERE s.firmware_id=? AND t.lang=? GROUP BY t.status",
        (fw_id, lang),
    )
    counts = {"new": 0, "auto": 0, "reviewed": 0, "approved": 0}
    for r in rows:
        counts[r["status"]] = r["c"]
    total = sum(counts.values()) or 1
    counts["total"] = sum(counts.values())
    counts["percent"] = round(100 * counts["approved"] / total)
    return counts


# ------------------------------------------------------------------ пакет жинау

def build_package(fw_id: int, lang: str, user_id: int | None) -> int:
    """Бекітілген аудармалардан ZIP-пакет жинап, манифестке Ed25519 қолтаңбасын қою."""
    fw = db.query(
        "SELECT f.*, e.hw_id, e.charset, e.ecu_type FROM firmware f JOIN ecus e ON e.id=f.ecu_id WHERE f.id=?",
        (fw_id,), one=True)
    if fw is None:
        raise LocalizationError("БЖ табылмады")
    rows = translation_rows(fw_id, lang)
    not_ready = [r["key"] for r in rows if r["status"] != "approved"]
    if not_ready:
        raise LocalizationError(f"{len(not_ready)} жол бекітілмеген (мысалы: {', '.join(not_ready[:3])})")
    bad = [r["key"] for r in rows if r["issues"]]
    if bad:
        raise LocalizationError(f"{len(bad)} жолда қате бар (мысалы: {', '.join(bad[:3])})")

    prev = db.query("SELECT COUNT(*) c FROM packages WHERE firmware_id=? AND lang=?", (fw_id, lang), one=True)["c"]
    package_version = f"{fw['version']}-{lang}.{prev + 1}"

    strings_map = {r["key"]: r["text"] for r in rows}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(f"res/strings_{lang}.json",
                    json.dumps(strings_map, ensure_ascii=False, indent=2, sort_keys=True))
        zf.writestr("res/locale.conf", f"default_locale={lang}\nfallback=zh\n")
        zf.writestr("META-INF/info.json", json.dumps({
            "ecu_hw_id": fw["hw_id"], "ecu_type": fw["ecu_type"],
            "firmware_version": fw["version"], "lang": lang, "strings": len(strings_map),
        }, ensure_ascii=False, indent=2))
    payload = buf.getvalue()

    digest = security.sha256_hex(payload)
    package_uuid = str(uuid.uuid4())
    filename = f"{fw['hw_id']}_{package_version}.lpk"
    path = os.path.join(current_app.config["PACKAGE_DIR"], filename)
    with open(path, "wb") as fh:
        fh.write(payload)

    created = datetime.now(timezone.utc).replace(microsecond=0)
    manifest = {
        "schema": 1,
        "package_uuid": package_uuid,
        "file": filename,
        "ecu_hw_id": fw["hw_id"],
        "firmware_version": fw["version"],
        "package_version": package_version,
        "lang": lang,
        "sha256": digest,
        "size": len(payload),
        "created_at": created.isoformat(),
        "expires_at": (created + timedelta(days=180)).isoformat(),
        "key_id": security.key_id(),
    }
    signature = security.sign_manifest(manifest)

    pkg_id = db.execute(
        "INSERT INTO packages (firmware_id, lang, package_version, path, sha256, size, manifest, "
        "signature, key_id, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (fw_id, lang, package_version, path, digest, len(payload),
         json.dumps(manifest, ensure_ascii=False), signature, manifest["key_id"], user_id, db.now_iso()),
    )
    db.audit(f"user:{user_id}", "package.build",
             f"{filename} sha256={digest[:16]}… қолтаңба key_id={manifest['key_id']}")
    return pkg_id


def verify_stored_package(pkg) -> tuple[bool, str]:
    """Сервердегі пакеттің тұтастығын қайта тексеру."""
    manifest = json.loads(pkg["manifest"])
    if not security.verify_manifest(manifest, pkg["signature"], security.public_key_pem()):
        return False, "Манифест қолтаңбасы жарамсыз"
    try:
        with open(pkg["path"], "rb") as fh:
            data = fh.read()
    except FileNotFoundError:
        return False, "Пакет файлы табылмады"
    if security.sha256_hex(data) != manifest["sha256"]:
        return False, "SHA-256 сәйкес емес — файл өзгертілген"
    return True, "Қолтаңба мен хэш жарамды"
