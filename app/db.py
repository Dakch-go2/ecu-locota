"""SQLite дерекқорымен жұмыс: схема, қосылым, бастапқы деректер."""
import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone

from flask import current_app, g
from werkzeug.security import generate_password_hash

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    full_name TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('admin', 'engineer', 'translator'))
);

CREATE TABLE IF NOT EXISTS vehicle_models (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    brand TEXT NOT NULL,
    model TEXT NOT NULL,
    year INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ecus (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    model_id INTEGER NOT NULL REFERENCES vehicle_models(id),
    name TEXT NOT NULL,
    ecu_type TEXT NOT NULL,          -- IVI, CLUSTER, TBOX ...
    hw_id TEXT NOT NULL UNIQUE,      -- аппараттық идентификатор
    charset TEXT NOT NULL,           -- дисплей шрифті қолдайтын алфавит
    default_max_len INTEGER NOT NULL DEFAULT 24
);

CREATE TABLE IF NOT EXISTS vehicles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vin TEXT UNIQUE NOT NULL,
    model_id INTEGER NOT NULL REFERENCES vehicle_models(id),
    owner TEXT,
    device_secret TEXT NOT NULL,     -- HMAC кілті (көлік агентінде сақталады)
    last_seen TEXT
);

CREATE TABLE IF NOT EXISTS vehicle_ecus (
    vehicle_id INTEGER NOT NULL REFERENCES vehicles(id),
    ecu_id INTEGER NOT NULL REFERENCES ecus(id),
    sw_version TEXT NOT NULL,
    language TEXT NOT NULL DEFAULT 'zh',
    PRIMARY KEY (vehicle_id, ecu_id)
);

CREATE TABLE IF NOT EXISTS firmware (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ecu_id INTEGER NOT NULL REFERENCES ecus(id),
    version TEXT NOT NULL,
    source_lang TEXT NOT NULL DEFAULT 'zh',
    filename TEXT NOT NULL,
    uploaded_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS strings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    firmware_id INTEGER NOT NULL REFERENCES firmware(id),
    key TEXT NOT NULL,
    source_text TEXT NOT NULL,
    max_len INTEGER NOT NULL,
    UNIQUE (firmware_id, key)
);

CREATE TABLE IF NOT EXISTS translations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    string_id INTEGER NOT NULL REFERENCES strings(id),
    lang TEXT NOT NULL,
    text TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'new'
        CHECK (status IN ('new', 'auto', 'reviewed', 'approved')),
    updated_at TEXT,
    UNIQUE (string_id, lang)
);

CREATE TABLE IF NOT EXISTS packages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    firmware_id INTEGER NOT NULL REFERENCES firmware(id),
    lang TEXT NOT NULL,
    package_version TEXT NOT NULL,
    path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    size INTEGER NOT NULL,
    manifest TEXT NOT NULL,
    signature TEXT NOT NULL,
    key_id TEXT NOT NULL,
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS campaigns (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    package_id INTEGER NOT NULL REFERENCES packages(id),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'paused', 'done')),
    created_by INTEGER REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS campaign_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    campaign_id INTEGER NOT NULL REFERENCES campaigns(id),
    vehicle_id INTEGER NOT NULL REFERENCES vehicles(id),
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'offered', 'downloaded', 'installed', 'failed', 'rolled_back')),
    message TEXT,
    updated_at TEXT,
    UNIQUE (campaign_id, vehicle_id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT
);

CREATE TABLE IF NOT EXISTS used_nonces (
    nonce TEXT PRIMARY KEY,
    ts INTEGER NOT NULL
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def get_db() -> sqlite3.Connection:
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["DATABASE"])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_app(app):
    app.teardown_appcontext(close_db)


def query(sql, args=(), one=False):
    cur = get_db().execute(sql, args)
    rows = cur.fetchall()
    cur.close()
    return (rows[0] if rows else None) if one else rows


def execute(sql, args=()):
    conn = get_db()
    cur = conn.execute(sql, args)
    conn.commit()
    return cur.lastrowid


def audit(actor: str, action: str, details: str = ""):
    execute(
        "INSERT INTO audit_log (ts, actor, action, details) VALUES (?, ?, ?, ?)",
        (now_iso(), actor, action, details),
    )


def ensure_schema():
    conn = get_db()
    conn.executescript(SCHEMA)
    conn.commit()
    if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
        seed_demo_data()


# ---------------------------------------------------------------- бастапқы деректер

SAMPLE_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "sample_data")


def seed_demo_data():
    """Демонстрациялық деректер: пайдаланушылар, модельдер, ЭБА, көліктер, БЖ."""
    from . import localization

    conn = get_db()
    users = [
        ("admin", "Әкімші", "admin123", "admin"),
        ("engineer", "Инженер Д. Ахмет", "eng123", "engineer"),
        ("translator", "Аудармашы А. Сәрсен", "tr123", "translator"),
    ]
    for u, name, pw, role in users:
        conn.execute(
            "INSERT INTO users (username, full_name, password_hash, role) VALUES (?, ?, ?, ?)",
            (u, name, generate_password_hash(pw), role),
        )

    models = [
        ("Chery", "Tiggo 7 Pro", 2024),
        ("Haval", "Jolion", 2024),
        ("Geely", "Coolray", 2023),
        ("Changan", "CS55 Plus", 2024),
    ]
    for m in models:
        conn.execute("INSERT INTO vehicle_models (brand, model, year) VALUES (?, ?, ?)", m)

    ecus = [
        (1, "Мультимедиа блогы (IVI)", "IVI", "CHERY-T7P-IVI-A2", "cjk+cyrillic-kk", 24),
        (1, "Аспаптар панелі", "CLUSTER", "CHERY-T7P-ICM-B1", "cjk+cyrillic", 16),
        (2, "Мультимедиа блогы (IVI)", "IVI", "HAVAL-JOL-IVI-C3", "cjk+cyrillic-kk", 24),
        (3, "Мультимедиа блогы (IVI)", "IVI", "GEELY-CR-IVI-G5", "cjk+latin", 22),
        (4, "Мультимедиа блогы (IVI)", "IVI", "CHANGAN-CS55-IVI-D1", "cjk+cyrillic-kk", 24),
    ]
    for e in ecus:
        conn.execute(
            "INSERT INTO ecus (model_id, name, ecu_type, hw_id, charset, default_max_len) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            e,
        )

    vehicles = [
        ("LVVDB21B5PD000101", 1, "Сейітов Е.", [(1, "2.3.0"), (2, "1.4.2")]),
        ("LVVDB21B7PD000102", 1, "Мұратова А.", [(1, "2.3.0"), (2, "1.4.2")]),
        ("LVVDB21B9PD000103", 1, "Жұмабаев Т.", [(1, "2.2.5"), (2, "1.4.0")]),
        ("LGWEF4A51RH000201", 2, "Оспанов Б.", [(3, "5.1.0")]),
        ("LGWEF4A53RH000202", 2, "Кәрімова Д.", [(3, "5.1.0")]),
        ("L6T7944Z8PN000301", 3, "Ахметов Н.", [(4, "3.0.7")]),
        ("LS5A3DJE1RB000401", 4, "Бекова С.", [(5, "1.9.1")]),
    ]
    for vin, model_id, owner, ecu_list in vehicles:
        cur = conn.execute(
            "INSERT INTO vehicles (vin, model_id, owner, device_secret) VALUES (?, ?, ?, ?)",
            (vin, model_id, owner, secrets.token_hex(32)),
        )
        for ecu_id, ver in ecu_list:
            conn.execute(
                "INSERT INTO vehicle_ecus (vehicle_id, ecu_id, sw_version, language) VALUES (?, ?, ?, 'zh')",
                (cur.lastrowid, ecu_id, ver),
            )
    conn.commit()

    # Демо-көліктің құпия кілтін тұрақты қыламыз, агент симуляторы осы кілтті пайдаланады
    conn.execute(
        "UPDATE vehicles SET device_secret = ? WHERE vin = ?",
        ("9f1c2a7e5b3d4c6a8e0f1b2d3c4a5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d", "LVVDB21B5PD000101"),
    )
    conn.commit()

    # Chery IVI ресурстық файлын жүктеу
    path = os.path.join(SAMPLE_DIR, "chery_tiggo7pro_ivi_v2.4.0_strings_zh.json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        fw_id = localization.import_resource(data, ecu_id=1, version="2.4.0",
                                             filename=os.path.basename(path), user_id=2)
        # қазақ тіліне автоаударма жасап, бір бөлігін бекітеміз (демо үшін)
        localization.auto_translate(fw_id, "kk")
        localization.auto_translate(fw_id, "ru")
        manual_ru = {"light.ambient": "Подсветка салона", "lock.child": "Детский замок"}
        for key, text in manual_ru.items():
            conn.execute(
                "UPDATE translations SET text=?, status='reviewed' WHERE lang='ru' AND string_id="
                "(SELECT id FROM strings WHERE firmware_id=? AND key=?)", (text, fw_id, key))
        conn.execute(
            "UPDATE translations SET status='approved' WHERE lang='ru' AND string_id IN "
            "(SELECT id FROM strings WHERE firmware_id=?)",
            (fw_id,),
        )
        conn.commit()

    path2 = os.path.join(SAMPLE_DIR, "haval_jolion_ivi_v5.2.0_strings_zh.json")
    if os.path.exists(path2):
        with open(path2, encoding="utf-8") as fh:
            data = json.load(fh)
        localization.import_resource(data, ecu_id=3, version="5.2.0",
                                     filename=os.path.basename(path2), user_id=2)

    audit("system", "seed", "Демонстрациялық деректер жүктелді")
