"""Жергіліктендіру модулінің тесттері."""
import pytest

from app import db, localization


def test_seed_imported_and_auto_translated(app):
    with app.app_context():
        p = localization.progress(1, "kk")
        assert p["total"] >= 40
        assert p["auto"] > 0          # глоссарий бойынша аударылған
        assert p["new"] > 0           # глоссарийде жоқ жолдар аудармашыға қалды


def test_validation_length_and_charset():
    assert localization.validate_text("", 10, "cjk+cyrillic-kk") == ["аударылмаған"]
    assert any("ұзындығы" in i for i in localization.validate_text("Өте ұзын мәтін жолы", 5, "cjk+cyrillic-kk"))
    assert any("кириллица" in i for i in localization.validate_text("Баптаулар", 20, "cjk+latin"))
    assert any("қазақ" in i for i in localization.validate_text("Қайта", 20, "cjk+cyrillic"))
    assert localization.validate_text("Settings", 20, "cjk+latin") == []


def test_build_refused_until_all_approved(app):
    with app.app_context():
        with pytest.raises(localization.LocalizationError):
            localization.build_package(1, "kk", 1)


def test_build_signed_package(app):
    with app.app_context():
        pkg_id = localization.build_package(1, "ru", 2)   # ru демо-деректерде толық бекітілген
        pkg = db.query("SELECT * FROM packages WHERE id=?", (pkg_id,), one=True)
        ok, msg = localization.verify_stored_package(pkg)
        assert ok, msg
        # файлды бұзсақ — тексеру сәтсіз болуы керек
        with open(pkg["path"], "r+b") as fh:
            fh.seek(10); b = fh.read(1); fh.seek(10); fh.write(bytes([b[0] ^ 1]))
        ok, msg = localization.verify_stored_package(pkg)
        assert not ok and "SHA-256" in msg
