"""Веб-интерфейс беттері."""
import json
import secrets

from flask import (Blueprint, Response, abort, flash, g, redirect, render_template, request,
                   session, url_for)

from . import db, glossary, localization, security
from .auth import login_required, roles_required

bp = Blueprint("views", __name__)


# ------------------------------------------------------------------ CSRF қорғанысы

@bp.app_context_processor
def inject_csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return {"csrf_token": session["csrf"], "LANGS": glossary.SUPPORTED_LANGS}


@bp.before_app_request
def check_csrf():
    if request.method == "POST" and not request.path.startswith("/api/") and request.endpoint != "auth.login":
        if request.form.get("csrf") != session.get("csrf"):
            abort(400, "CSRF токені жарамсыз")


def actor():
    return g.user["username"] if g.user else "anon"


# ------------------------------------------------------------------ бақылау тақтасы

@bp.route("/")
@login_required
def dashboard():
    stats = {
        "vehicles": db.query("SELECT COUNT(*) c FROM vehicles", one=True)["c"],
        "ecus": db.query("SELECT COUNT(*) c FROM ecus", one=True)["c"],
        "firmware": db.query("SELECT COUNT(*) c FROM firmware", one=True)["c"],
        "packages": db.query("SELECT COUNT(*) c FROM packages", one=True)["c"],
        "campaigns": db.query("SELECT COUNT(*) c FROM campaigns WHERE status='active'", one=True)["c"],
    }
    target_stats = {r["status"]: r["c"] for r in db.query(
        "SELECT status, COUNT(*) c FROM campaign_targets GROUP BY status")}
    fw_list = db.query(
        "SELECT f.id, f.version, e.hw_id, m.brand, m.model FROM firmware f "
        "JOIN ecus e ON e.id=f.ecu_id JOIN vehicle_models m ON m.id=e.model_id ORDER BY f.id DESC LIMIT 5")
    progress = []
    for fw in fw_list:
        for lang in ("kk", "ru"):
            p = localization.progress(fw["id"], lang)
            progress.append({"fw": fw, "lang": lang, **p})
    recent = db.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 8")
    return render_template("dashboard.html", stats=stats, target_stats=target_stats,
                           progress=progress, recent=recent)


# ------------------------------------------------------------------ модельдер мен ЭБА

@bp.route("/models", methods=["GET", "POST"])
@login_required
def models():
    if request.method == "POST":
        if g.user["role"] not in ("admin", "engineer"):
            abort(403)
        form = request.form
        if form.get("kind") == "model":
            db.execute("INSERT INTO vehicle_models (brand, model, year) VALUES (?, ?, ?)",
                       (form["brand"].strip(), form["model"].strip(), int(form["year"])))
            db.audit(actor(), "model.add", f"{form['brand']} {form['model']}")
        else:
            try:
                db.execute(
                    "INSERT INTO ecus (model_id, name, ecu_type, hw_id, charset, default_max_len) VALUES (?,?,?,?,?,?)",
                    (int(form["model_id"]), form["name"].strip(), form["ecu_type"], form["hw_id"].strip(),
                     form["charset"], int(form.get("default_max_len") or 24)))
                db.audit(actor(), "ecu.add", form["hw_id"])
            except Exception as exc:  # noqa: BLE001
                flash(f"ЭБА қосылмады: {exc}", "error")
        return redirect(url_for("views.models"))
    model_rows = db.query("SELECT * FROM vehicle_models ORDER BY brand, model")
    ecus = db.query("SELECT e.*, m.brand, m.model FROM ecus e JOIN vehicle_models m ON m.id=e.model_id ORDER BY m.brand")
    return render_template("models.html", models=model_rows, ecus=ecus)


# ------------------------------------------------------------------ көліктер

@bp.route("/vehicles", methods=["GET", "POST"])
@login_required
def vehicles():
    new_secret = None
    if request.method == "POST":
        if g.user["role"] not in ("admin", "engineer"):
            abort(403)
        vin = request.form["vin"].strip().upper()
        if len(vin) != 17:
            flash("VIN 17 таңбадан тұруы керек", "error")
        else:
            model_id = int(request.form["model_id"])
            secret = secrets.token_hex(32)
            try:
                vid = db.execute("INSERT INTO vehicles (vin, model_id, owner, device_secret) VALUES (?,?,?,?)",
                                 (vin, model_id, request.form.get("owner", ""), secret))
                for e in db.query("SELECT id FROM ecus WHERE model_id=?", (model_id,)):
                    db.execute("INSERT INTO vehicle_ecus (vehicle_id, ecu_id, sw_version, language) VALUES (?,?,?,'zh')",
                               (vid, e["id"], request.form.get("sw_version") or "1.0.0"))
                db.audit(actor(), "vehicle.add", vin)
                new_secret = (vin, secret)
            except Exception:  # noqa: BLE001
                flash("Мұндай VIN бар", "error")
    rows = db.query(
        "SELECT v.*, m.brand, m.model, "
        "(SELECT GROUP_CONCAT(e.ecu_type || ' ' || ve.sw_version || ' [' || ve.language || ']', ', ') "
        " FROM vehicle_ecus ve JOIN ecus e ON e.id=ve.ecu_id WHERE ve.vehicle_id=v.id) AS ecu_state "
        "FROM vehicles v JOIN vehicle_models m ON m.id=v.model_id ORDER BY v.id")
    return render_template("vehicles.html", vehicles=rows,
                           models=db.query("SELECT * FROM vehicle_models"), new_secret=new_secret)


@bp.route("/vehicles/<int:vid>")
@login_required
def vehicle_detail(vid):
    v = db.query("SELECT v.*, m.brand, m.model FROM vehicles v JOIN vehicle_models m ON m.id=v.model_id WHERE v.id=?",
                 (vid,), one=True) or abort(404)
    ecus = db.query("SELECT e.*, ve.sw_version, ve.language FROM vehicle_ecus ve JOIN ecus e ON e.id=ve.ecu_id "
                    "WHERE ve.vehicle_id=?", (vid,))
    history = db.query(
        "SELECT ct.*, c.name, p.package_version FROM campaign_targets ct JOIN campaigns c ON c.id=ct.campaign_id "
        "JOIN packages p ON p.id=c.package_id WHERE ct.vehicle_id=? ORDER BY ct.id DESC", (vid,))
    return render_template("vehicle_detail.html", v=v, ecus=ecus, history=history)


# ------------------------------------------------------------------ БЖ ресурстары

@bp.route("/firmware", methods=["GET", "POST"])
@login_required
def firmware():
    if request.method == "POST":
        if g.user["role"] not in ("admin", "engineer"):
            abort(403)
        f = request.files.get("file")
        if not f or not f.filename.endswith(".json"):
            flash("JSON форматындағы ресурс файлын таңдаңыз", "error")
        else:
            try:
                data = json.loads(f.read().decode("utf-8"))
                fw_id = localization.import_resource(
                    data, int(request.form["ecu_id"]), request.form["version"].strip() or data.get("version", "1.0.0"),
                    f.filename, g.user["id"])
                flash("Ресурс файлы жүктелді", "ok")
                return redirect(url_for("views.firmware_detail", fw_id=fw_id))
            except (ValueError, localization.LocalizationError) as exc:
                flash(f"Қате: {exc}", "error")
    rows = db.query(
        "SELECT f.*, e.hw_id, e.ecu_type, m.brand, m.model, "
        "(SELECT COUNT(*) FROM strings s WHERE s.firmware_id=f.id) AS n_strings "
        "FROM firmware f JOIN ecus e ON e.id=f.ecu_id JOIN vehicle_models m ON m.id=e.model_id ORDER BY f.id DESC")
    ecus = db.query("SELECT e.*, m.brand, m.model FROM ecus e JOIN vehicle_models m ON m.id=e.model_id")
    return render_template("firmware.html", firmware=rows, ecus=ecus)


@bp.route("/firmware/<int:fw_id>")
@login_required
def firmware_detail(fw_id):
    fw = db.query(
        "SELECT f.*, e.hw_id, e.ecu_type, e.charset, m.brand, m.model FROM firmware f "
        "JOIN ecus e ON e.id=f.ecu_id JOIN vehicle_models m ON m.id=e.model_id WHERE f.id=?",
        (fw_id,), one=True) or abort(404)
    progress = {lang: localization.progress(fw_id, lang) for lang in glossary.SUPPORTED_LANGS}
    packages = db.query("SELECT * FROM packages WHERE firmware_id=? ORDER BY id DESC", (fw_id,))
    strings = db.query("SELECT * FROM strings WHERE firmware_id=? ORDER BY key LIMIT 8", (fw_id,))
    return render_template("firmware_detail.html", fw=fw, progress=progress, packages=packages, strings=strings)


@bp.route("/firmware/<int:fw_id>/translate/<lang>", methods=["GET", "POST"])
@login_required
def translate(fw_id, lang):
    if lang not in glossary.SUPPORTED_LANGS:
        abort(404)
    fw = db.query(
        "SELECT f.*, e.hw_id, e.charset, m.brand, m.model FROM firmware f JOIN ecus e ON e.id=f.ecu_id "
        "JOIN vehicle_models m ON m.id=e.model_id WHERE f.id=?", (fw_id,), one=True) or abort(404)
    if request.method == "POST":
        action = request.form.get("action")
        if action == "auto":
            n = localization.auto_translate(fw_id, lang)
            db.audit(actor(), "translate.auto", f"fw={fw_id} {lang}: {n} жол")
            flash(f"Глоссарий бойынша {n} жол аударылды", "ok")
        elif action == "approve_all":
            if g.user["role"] not in ("admin", "engineer"):
                abort(403)
            rows = localization.translation_rows(fw_id, lang)
            ok_ids = [r["tid"] for r in rows if not r["issues"] and r["status"] in ("auto", "reviewed")]
            for tid in ok_ids:
                db.execute("UPDATE translations SET status='approved', updated_at=? WHERE id=?", (db.now_iso(), tid))
            db.audit(actor(), "translate.approve", f"fw={fw_id} {lang}: {len(ok_ids)} жол")
            flash(f"{len(ok_ids)} жол бекітілді (қатесі бар жолдар бекітілмейді)", "ok")
        else:  # save
            for key, value in request.form.items():
                if key.startswith("t_"):
                    tid = int(key[2:])
                    row = db.query("SELECT text, status FROM translations WHERE id=?", (tid,), one=True)
                    value = value.strip()
                    if row and value != row["text"]:
                        db.execute("UPDATE translations SET text=?, status=?, updated_at=? WHERE id=?",
                                   (value, "reviewed" if value else "new", db.now_iso(), tid))
            db.audit(actor(), "translate.save", f"fw={fw_id} {lang}")
            flash("Аудармалар сақталды", "ok")
        return redirect(url_for("views.translate", fw_id=fw_id, lang=lang))
    rows = localization.translation_rows(fw_id, lang)
    return render_template("translate.html", fw=fw, lang=lang, rows=rows,
                           progress=localization.progress(fw_id, lang))


@bp.route("/firmware/<int:fw_id>/build/<lang>", methods=["POST"])
@roles_required("admin", "engineer")
def build(fw_id, lang):
    try:
        pkg_id = localization.build_package(fw_id, lang, g.user["id"])
        flash("Пакет жиналды және Ed25519 кілтімен қол қойылды", "ok")
        return redirect(url_for("views.package_detail", pkg_id=pkg_id))
    except localization.LocalizationError as exc:
        flash(f"Пакет жиналмады: {exc}", "error")
        return redirect(url_for("views.firmware_detail", fw_id=fw_id))


# ------------------------------------------------------------------ пакеттер

@bp.route("/packages")
@login_required
def packages():
    rows = db.query(
        "SELECT p.*, f.version, e.hw_id, m.brand, m.model FROM packages p JOIN firmware f ON f.id=p.firmware_id "
        "JOIN ecus e ON e.id=f.ecu_id JOIN vehicle_models m ON m.id=e.model_id ORDER BY p.id DESC")
    return render_template("packages.html", packages=rows)


@bp.route("/packages/<int:pkg_id>")
@login_required
def package_detail(pkg_id):
    p = db.query("SELECT p.*, e.hw_id FROM packages p JOIN firmware f ON f.id=p.firmware_id "
                 "JOIN ecus e ON e.id=f.ecu_id WHERE p.id=?", (pkg_id,), one=True) or abort(404)
    ok, msg = localization.verify_stored_package(p)
    manifest = json.dumps(json.loads(p["manifest"]), ensure_ascii=False, indent=2)
    return render_template("package_detail.html", p=p, manifest=manifest, ok=ok, msg=msg)


@bp.route("/packages/<int:pkg_id>/manifest.json")
@login_required
def package_manifest(pkg_id):
    p = db.query("SELECT * FROM packages WHERE id=?", (pkg_id,), one=True) or abort(404)
    body = json.dumps({"manifest": json.loads(p["manifest"]), "signature": p["signature"]},
                      ensure_ascii=False, indent=2)
    return Response(body, mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename=manifest_{pkg_id}.json"})


# ------------------------------------------------------------------ OTA науқандары

@bp.route("/campaigns", methods=["GET", "POST"])
@login_required
def campaigns():
    if request.method == "POST":
        if g.user["role"] not in ("admin", "engineer"):
            abort(403)
        pkg = db.query("SELECT p.*, f.ecu_id FROM packages p JOIN firmware f ON f.id=p.firmware_id WHERE p.id=?",
                       (int(request.form["package_id"]),), one=True)
        if pkg is None:
            flash("Пакет табылмады", "error")
        else:
            cid = db.execute("INSERT INTO campaigns (name, package_id, status, created_by, created_at) VALUES (?,?,?,?,?)",
                             (request.form["name"].strip() or f"Науқан {pkg['package_version']}", pkg["id"], "active",
                              g.user["id"], db.now_iso()))
            targets = db.query("SELECT DISTINCT vehicle_id FROM vehicle_ecus WHERE ecu_id=?", (pkg["ecu_id"],))
            for t in targets:
                db.execute("INSERT INTO campaign_targets (campaign_id, vehicle_id, status, updated_at) VALUES (?,?, 'pending', ?)",
                           (cid, t["vehicle_id"], db.now_iso()))
            db.audit(actor(), "campaign.create", f"#{cid} пакет {pkg['package_version']}, {len(targets)} көлік")
            flash(f"Науқан құрылды: {len(targets)} көлік таңдалды", "ok")
            return redirect(url_for("views.campaign_detail", cid=cid))
    rows = db.query(
        "SELECT c.*, p.package_version, p.lang, "
        "(SELECT COUNT(*) FROM campaign_targets t WHERE t.campaign_id=c.id) AS total, "
        "(SELECT COUNT(*) FROM campaign_targets t WHERE t.campaign_id=c.id AND t.status='installed') AS done "
        "FROM campaigns c JOIN packages p ON p.id=c.package_id ORDER BY c.id DESC")
    pkgs = db.query("SELECT p.id, p.package_version, e.hw_id FROM packages p JOIN firmware f ON f.id=p.firmware_id "
                    "JOIN ecus e ON e.id=f.ecu_id ORDER BY p.id DESC")
    return render_template("campaigns.html", campaigns=rows, packages=pkgs)


@bp.route("/campaigns/<int:cid>", methods=["GET", "POST"])
@login_required
def campaign_detail(cid):
    c = db.query("SELECT c.*, p.package_version, p.sha256, p.lang FROM campaigns c JOIN packages p ON p.id=c.package_id "
                 "WHERE c.id=?", (cid,), one=True) or abort(404)
    if request.method == "POST":
        if g.user["role"] not in ("admin", "engineer"):
            abort(403)
        new_status = request.form.get("status")
        if new_status in ("active", "paused", "done"):
            db.execute("UPDATE campaigns SET status=? WHERE id=?", (new_status, cid))
            db.audit(actor(), "campaign.status", f"#{cid} → {new_status}")
        return redirect(url_for("views.campaign_detail", cid=cid))
    targets = db.query("SELECT t.*, v.vin, v.owner, v.last_seen FROM campaign_targets t JOIN vehicles v ON v.id=t.vehicle_id "
                       "WHERE t.campaign_id=? ORDER BY v.vin", (cid,))
    return render_template("campaign_detail.html", c=c, targets=targets)


# ------------------------------------------------------------------ аудит және қауіпсіздік

@bp.route("/audit")
@roles_required("admin", "engineer")
def audit_log():
    rows = db.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 300")
    return render_template("audit.html", rows=rows)


@bp.route("/security")
@login_required
def security_page():
    return render_template("security.html", pem=security.public_key_pem(), key_id=security.key_id())


@bp.route("/security/public_key.pem")
@login_required
def public_key():
    return Response(security.public_key_pem(), mimetype="application/x-pem-file",
                    headers={"Content-Disposition": "attachment; filename=locota_public_key.pem"})
