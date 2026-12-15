"""Thin HTTP client used by the Streamlit dashboard. The dashboard only talks to the
FastAPI backend; it never reads the database directly and shows only real API data.

Configuration (environment variables or .env, read through app.core.config.Settings):
  CIA_DASHBOARD_API_URL  backend base URL (default http://127.0.0.1:8000)
  CIA_API_KEY            sent as X-API-Key when set (must match the backend)
"""

from __future__ import annotations

from typing import Any

import httpx
import streamlit as st

from app.core.config import get_settings


class ApiError(Exception):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


def base_url() -> str:
    return get_settings().dashboard_api_url.rstrip("/")


@st.cache_resource
def _client(url: str, key: str | None) -> httpx.Client:
    headers = {"X-API-Key": key} if key else {}
    return httpx.Client(base_url=url, headers=headers, timeout=httpx.Timeout(300.0, connect=5.0))


def client() -> httpx.Client:
    key = get_settings().api_key
    return _client(base_url(), key.get_secret_value() if key else None)


def _request(method: str, path: str, **kw) -> httpx.Response:
    try:
        r = client().request(method, path, **kw)
    except httpx.ConnectError as exc:
        raise ApiError(f"Cannot reach the backend at {base_url()}. Start it with: "
                       f"uvicorn app.api.main:create_app --factory --host 127.0.0.1 --port 8000") from exc
    except httpx.HTTPError as exc:
        raise ApiError(f"Request to the backend failed: {type(exc).__name__}") from exc
    if r.status_code >= 400:
        try:
            detail = r.json().get("detail")
        except ValueError:
            detail = r.text[:300]
        raise ApiError(f"{r.status_code}: {detail}", r.status_code)
    return r


@st.cache_data(ttl=15, show_spinner=False)
def get(path: str, params: tuple[tuple[str, Any], ...] = ()) -> Any:
    """Cached GET. `params` is a tuple of pairs so it is hashable."""
    return _request("GET", path, params=list(params)).json()


def get_text(path: str, params: dict[str, Any]) -> bytes:
    return _request("GET", path, params=params).content


def post(path: str, **kw) -> Any:
    r = _request("POST", path, **kw)
    get.clear()  # mutations invalidate cached reads
    return r.json()
