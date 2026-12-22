"""Pytest fixtures for BlueFalcon UI (b-ui) Core."""

from __future__ import annotations

from pathlib import Path
import pytest

from app import create_app


@pytest.fixture()
def isolated_env(tmp_path: Path):
    data_dir = tmp_path / "data"
    modules_root = tmp_path / "modules"
    bin_dir = tmp_path / "bin"
    data_dir.mkdir()
    modules_root.mkdir()
    bin_dir.mkdir()
    return {
        "BF_DATA_DIR": data_dir,
        "BF_MODULES_ROOT": modules_root,
        "BF_BIN_DIR": bin_dir,
        "BF_CATALOG_FETCH_ENABLED": False,
        "TESTING": True,
    }


@pytest.fixture()
def app(isolated_env):
    return create_app(isolated_env)


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def authed_client(client):
    res = client.post(
        "/setup",
        data={
            "username": "admin",
            "password": "supersecret",
            "confirm_password": "supersecret",
        },
        follow_redirects=False,
    )
    assert res.status_code == 302
    return client
