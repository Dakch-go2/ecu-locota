import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import create_app  # noqa: E402


@pytest.fixture()
def app(tmp_path):
    app = create_app({
        "TESTING": True,
        "DATABASE": str(tmp_path / "test.sqlite3"),
        "PACKAGE_DIR": str(tmp_path / "packages"),
        "KEY_DIR": str(tmp_path / "keys"),
    })
    os.makedirs(app.config["PACKAGE_DIR"], exist_ok=True)
    yield app


@pytest.fixture()
def client(app):
    return app.test_client()


def login(client, username="engineer", password="eng123"):
    return client.post("/login", data={"username": username, "password": password})


def csrf(client):
    client.get("/")
    with client.session_transaction() as s:
        return s["csrf"]
