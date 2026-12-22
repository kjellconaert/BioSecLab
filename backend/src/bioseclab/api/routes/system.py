"""Local desktop helper routes for the web workbench."""

from __future__ import annotations

from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Request
from pydantic import Field

from bioseclab.domain import ContractModel
from bioseclab.errors import BioSecLabError
from bioseclab.file_dialog import select_path

router = APIRouter(prefix="/system", tags=["system"])

_LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
_LOCAL_CLIENT_HOSTS = {"127.0.0.1", "::1", "localhost", "testclient"}


class PathPickerRequest(ContractModel):
    kind: Literal["file", "directory"] = "file"


class PathPickerResponse(ContractModel):
    selected: bool
    kind: Literal["file", "directory"]
    path: str | None = Field(default=None, max_length=4096)


def _require_local_request(request: Request) -> None:
    """Reject picker requests that do not come from the local workbench origin."""
    client_host = request.client.host if request.client is not None else ""
    if client_host not in _LOCAL_CLIENT_HOSTS:
        raise BioSecLabError(
            "File dialogs are available only to local loopback clients.",
            code="LOCAL_CLIENT_REQUIRED",
        )
    fetch_site = request.headers.get("sec-fetch-site", "").lower()
    if fetch_site == "cross-site":
        raise BioSecLabError(
            "File dialogs can only be requested by the local workbench.",
            code="ORIGIN_NOT_ALLOWED",
        )
    origin = request.headers.get("origin")
    if origin:
        parsed = urlsplit(origin)
        host_header = request.headers.get("host", "").lower()
        if (
            parsed.scheme not in {"http", "https"}
            or parsed.hostname not in _LOOPBACK_HOSTS
            or parsed.netloc.lower() != host_header
        ):
            raise BioSecLabError(
                "File dialogs can only be requested by the local workbench.",
                code="ORIGIN_NOT_ALLOWED",
            )


@router.post("/select-path", response_model=PathPickerResponse)
def select_local_path(payload: PathPickerRequest, request: Request) -> PathPickerResponse:
    """Open a native file or folder dialog on the local machine.

    The API returns only the chosen path (or ``selected: false`` when the user
    cancels). It never lists files or directories.
    """
    _require_local_request(request)
    selected = select_path(payload.kind)
    return PathPickerResponse(selected=selected is not None, kind=payload.kind, path=selected)
