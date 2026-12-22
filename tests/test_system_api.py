"""Tests for the local desktop helper API (native path picker)."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from bioseclab import file_dialog
from bioseclab.api import create_app
from bioseclab.config import Settings
from bioseclab.file_dialog import FileDialogError, select_path


@pytest.fixture
def client(settings: Settings) -> TestClient:
    return TestClient(create_app(settings))


def test_select_path_returns_choice_and_cancel(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    selected_path = r"C:\data\reads.fastq"

    def fake_select(kind: str) -> str | None:
        calls.append(kind)
        return selected_path if kind == "file" else None

    monkeypatch.setattr("bioseclab.api.routes.system.select_path", fake_select)

    response = client.post("/api/v1/system/select-path", json={"kind": "file"})
    assert response.status_code == 200
    assert response.json() == {"selected": True, "kind": "file", "path": selected_path}

    cancelled = client.post("/api/v1/system/select-path", json={"kind": "directory"})
    assert cancelled.status_code == 200
    assert cancelled.json() == {"selected": False, "kind": "directory", "path": None}
    assert calls == ["file", "directory"]


def test_select_path_maps_dialog_errors_to_json(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    def failing(kind: str) -> str | None:
        raise FileDialogError("No graphical display is available for a file dialog.")

    monkeypatch.setattr("bioseclab.api.routes.system.select_path", failing)
    response = client.post("/api/v1/system/select-path", json={"kind": "file"})
    assert response.status_code == 400
    assert response.json()["error"]["code"] == "FILE_DIALOG_UNAVAILABLE"


def test_select_path_rejects_invalid_kind(client: TestClient) -> None:
    response = client.post("/api/v1/system/select-path", json={"kind": "other"})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "REQUEST_VALIDATION_FAILED"


def test_select_path_rejects_cross_origin_requests(client: TestClient) -> None:
    cross_origin = client.post(
        "/api/v1/system/select-path",
        json={"kind": "file"},
        headers={"Origin": "http://evil.example"},
    )
    assert cross_origin.status_code == 400
    assert cross_origin.json()["error"]["code"] == "ORIGIN_NOT_ALLOWED"

    wrong_port = client.post(
        "/api/v1/system/select-path",
        json={"kind": "file"},
        headers={"Origin": "http://127.0.0.1:9999", "Host": "127.0.0.1:8000"},
    )
    assert wrong_port.status_code == 400
    assert wrong_port.json()["error"]["code"] == "ORIGIN_NOT_ALLOWED"

    cross_site = client.post(
        "/api/v1/system/select-path",
        json={"kind": "file"},
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert cross_site.status_code == 400
    assert cross_site.json()["error"]["code"] == "ORIGIN_NOT_ALLOWED"


def test_select_path_accepts_same_origin_local_request(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("bioseclab.api.routes.system.select_path", lambda kind: "/tmp/selected.txt")
    response = client.post(
        "/api/v1/system/select-path",
        json={"kind": "file"},
        headers={"Origin": "http://127.0.0.1:8000", "Host": "127.0.0.1:8000"},
    )
    assert response.status_code == 200
    assert response.json()["path"] == "/tmp/selected.txt"


def test_file_dialog_rejects_unknown_kind() -> None:
    with pytest.raises(FileDialogError) as exc_info:
        select_path("other")  # type: ignore[arg-type]
    assert exc_info.value.code == "FILE_DIALOG_INVALID_KIND"


def test_file_dialog_rejects_concurrent_dialogs() -> None:
    assert file_dialog._DIALOG_LOCK.acquire(blocking=False)
    try:
        with pytest.raises(FileDialogError) as exc_info:
            select_path("file")
        assert exc_info.value.code == "FILE_DIALOG_BUSY"
    finally:
        file_dialog._DIALOG_LOCK.release()
