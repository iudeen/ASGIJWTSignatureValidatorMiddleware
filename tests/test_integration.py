"""End-to-end tests: the middleware installed in a FastAPI app, as shown in the README."""

import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from fastapi import FastAPI
from pydantic import BaseModel

from jwt_signature_validator import EncodedPayloadSignatureMiddleware
from tests.utils import encode_payload

SECRET = "hello" * 100
JSON_HEADERS = {"content-type": "application/json"}


class Model(BaseModel):
    text: str


def create_client(base_url: str = "http://testserver", **options: Any) -> httpx.AsyncClient:
    app = FastAPI()
    settings: dict[str, Any] = {"jwt_secret": SECRET, "jwt_algorithms": ["HS256"], "protect_hosts": ["*"], **options}
    app.add_middleware(EncodedPayloadSignatureMiddleware, **settings)

    @app.api_route("/", methods=["POST", "PUT", "DELETE"])
    async def check(req: Model) -> Model:
        return req

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=base_url)


@pytest.mark.asyncio
@pytest.mark.parametrize("method", ["POST", "PUT", "DELETE"])
async def test_signed_payload_reaches_endpoint(method: str) -> None:
    async with create_client() as client:
        token = encode_payload({"text": "héllo"}, SECRET, "HS256")
        r = await client.request(method, "/", content=token, headers=JSON_HEADERS)
    assert r.status_code == 200
    assert r.json() == {"text": "héllo"}


@pytest.mark.asyncio
async def test_signed_payload_sent_in_chunks() -> None:
    token = encode_payload({"text": "hello"}, SECRET, "HS256").encode()

    async def chunks() -> AsyncIterator[bytes]:
        for start in range(0, len(token), 10):
            yield token[start : start + 10]

    async with create_client() as client:
        r = await client.post("/", content=chunks(), headers=JSON_HEADERS)
    assert r.status_code == 200
    assert r.json() == {"text": "hello"}


@pytest.mark.asyncio
async def test_signed_payload_is_still_validated_by_fastapi() -> None:
    async with create_client() as client:
        token = encode_payload({"wrong": "field"}, SECRET, "HS256")
        r = await client.post("/", content=token, headers=JSON_HEADERS)
    assert r.status_code == 422


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "content",
    [
        pytest.param('{"text": "hello"}', id="unsigned"),
        pytest.param("", id="empty"),
        pytest.param(b"\xff\xfe", id="not-utf8"),
        pytest.param(jwt.encode({"text": "hello"}, "x" * 64, "HS256"), id="wrong-key"),
        pytest.param(jwt.encode({"text": "hello"}, SECRET, "HS512"), id="algorithm-not-allowed"),
        pytest.param(jwt.encode({"text": "hello"}, "", "none"), id="algorithm-none"),
        pytest.param(jwt.encode({"text": "hello", "exp": int(time.time()) - 60}, SECRET, "HS256"), id="expired"),
    ],
)
async def test_invalid_payload_is_rejected(content: str | bytes) -> None:
    async with create_client() as client:
        r = await client.post("/", content=content, headers=JSON_HEADERS)
    assert r.status_code == 403


@pytest.mark.asyncio
async def test_missing_content_type_is_rejected() -> None:
    async with create_client() as client:
        r = await client.post("/", content=encode_payload({"text": "hello"}, SECRET, "HS256"))
    assert r.status_code == 406


@pytest.mark.asyncio
async def test_get_without_body_passes_through() -> None:
    async with create_client() as client:
        r = await client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("base_url", "expected_status"),
    [
        ("http://api.example.com", 403),
        ("http://api.example.com:8000", 403),
        ("http://example.com", 200),
        ("http://badexample.com", 200),
    ],
)
async def test_wildcard_host_protection(base_url: str, expected_status: int) -> None:
    """Unsigned JSON is only rejected on hosts matching the wildcard."""
    async with create_client(base_url, protect_hosts=["*.example.com"]) as client:
        r = await client.post("/", json={"text": "hello"})
    assert r.status_code == expected_status


@pytest.mark.asyncio
async def test_secret_loaded_from_file(tmp_path: Path) -> None:
    secret_file = tmp_path / "secret"
    secret_file.write_text(SECRET)
    async with create_client(jwt_secret=None, secret_path=secret_file) as client:
        valid = await client.post("/", content=encode_payload({"text": "hello"}, SECRET, "HS256"), headers=JSON_HEADERS)
        invalid = await client.post(
            "/", content=encode_payload({"text": "hello"}, "x" * 64, "HS256"), headers=JSON_HEADERS
        )
    assert valid.status_code == 200
    assert invalid.status_code == 403
