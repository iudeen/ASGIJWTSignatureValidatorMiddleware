"""End-to-end tests: the middleware installed in a FastAPI app, as shown in the README."""

import re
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
from jwt_signature_validator.exceptions import HTTPException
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

    @app.post("/webhooks/stripe")
    async def stripe_webhook(req: Model) -> Model:
        return req

    @app.post("/webhooks/stripe-extra")
    async def stripe_webhook_extra(req: Model) -> Model:
        return req

    @app.post("/public/{item:path}")
    async def public_endpoint(item: str, req: Model) -> dict[str, str]:
        return {"item": item, "text": req.text}

    @app.post("/public-admin")
    async def public_admin(req: Model) -> Model:
        return req

    @app.post("/api/v2/open/ping")
    async def open_ping(req: Model) -> Model:
        return req

    @app.post("/webhooks/plain")
    async def plain_webhook() -> dict[str, str]:
        return {"received": "ok"}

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


@pytest.mark.asyncio
async def test_exclude_paths_exact_match() -> None:
    async with create_client(exclude_paths=["/webhooks/stripe"]) as client:
        excluded = await client.post("/webhooks/stripe", json={"text": "unsigned"})
        sibling_unsigned = await client.post("/webhooks/stripe-extra", json={"text": "unsigned"})
        sibling_signed = await client.post(
            "/webhooks/stripe-extra",
            content=encode_payload({"text": "signed"}, SECRET, "HS256"),
            headers=JSON_HEADERS,
        )
        protected = await client.post("/", json={"text": "unsigned"})
    assert excluded.status_code == 200
    assert excluded.json() == {"text": "unsigned"}
    assert sibling_unsigned.status_code == 403
    assert sibling_signed.status_code == 200
    assert sibling_signed.json() == {"text": "signed"}
    assert protected.status_code == 403


@pytest.mark.asyncio
async def test_exclude_paths_wildcard_prefix() -> None:
    async with create_client(exclude_paths=["/public/*"]) as client:
        root_dir = await client.post("/public/", json={"text": "root"})
        nested = await client.post("/public/v1/echo", json={"text": "hello"})
        lookalike_unsigned = await client.post("/public-admin", json={"text": "hello"})
        lookalike_signed = await client.post(
            "/public-admin",
            content=encode_payload({"text": "signed"}, SECRET, "HS256"),
            headers=JSON_HEADERS,
        )
        protected = await client.post("/", json={"text": "hello"})
    assert root_dir.status_code == 200
    assert root_dir.json() == {"item": "", "text": "root"}
    assert nested.status_code == 200
    assert nested.json() == {"item": "v1/echo", "text": "hello"}
    assert lookalike_unsigned.status_code == 403
    assert lookalike_signed.status_code == 200
    assert lookalike_signed.json() == {"text": "signed"}
    assert protected.status_code == 403


@pytest.mark.asyncio
async def test_exclude_paths_regex_pattern() -> None:
    async with create_client(exclude_paths=[re.compile(r"^/api/v\d+/open/.*$")]) as client:
        matched = await client.post("/api/v2/open/ping", json={"text": "pong"})
        protected = await client.post("/", json={"text": "pong"})
    assert matched.status_code == 200
    assert matched.json() == {"text": "pong"}
    assert protected.status_code == 403


@pytest.mark.asyncio
async def test_exclude_paths_skips_content_type_check() -> None:
    async with create_client(exclude_paths=["/webhooks/plain"]) as client:
        r = await client.post("/webhooks/plain", content=b"raw-ping")
    assert r.status_code == 200
    assert r.json() == {"received": "ok"}


@pytest.mark.asyncio
@pytest.mark.parametrize("raw_path", ["/public/../", ""])
async def test_exclude_paths_prevents_path_traversal_and_empty_path_bypass(raw_path: str) -> None:
    """A traversal path like /public/../ or an empty path must not match /public/*."""

    async def app(scope: Any, receive: Any, send: Any) -> None:
        await receive()

    middleware = EncodedPayloadSignatureMiddleware(
        app,
        jwt_secret=SECRET,
        jwt_algorithms=["HS256"],
        exclude_paths=["/public/*"],
    )

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b'{"text": "unsigned"}', "more_body": False}

    scope = {
        "type": "http",
        "method": "POST",
        "path": raw_path,
        "headers": [(b"host", b"testserver"), (b"content-type", b"application/json")],
    }

    with pytest.raises(HTTPException) as exc_info:
        await middleware(scope, receive, None)
    assert exc_info.value.status_code == 403


@pytest.mark.parametrize(
    "invalid_pattern",
    [
        "webhooks/stripe",
        "/public*",
        "/public/*/items",
        "/public/**",
    ],
)
def test_exclude_paths_rejects_invalid_patterns(invalid_pattern: str) -> None:
    with pytest.raises(AssertionError):
        EncodedPayloadSignatureMiddleware(
            object(),
            jwt_secret=SECRET,
            jwt_algorithms=["HS256"],
            exclude_paths=[invalid_pattern],
        )
