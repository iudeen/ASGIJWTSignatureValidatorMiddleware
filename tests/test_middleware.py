import json
from typing import Any

import httpx
import pytest
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.types import Receive, Scope, Send

from jwt_signature_validator import EncodedPayloadSignatureMiddleware
from jwt_signature_validator.exceptions import HTTPException
from tests.utils import encode_payload, encode_payload_modify, generate_large_data


@pytest.mark.asyncio
async def test_unprotected_request() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive=receive)
        data = await request.json()
        response = JSONResponse(data)
        await response(scope, receive, send)

    app = EncodedPayloadSignatureMiddleware(
        app,
        jwt_secret="hello" * 100,
        jwt_algorithms=["HS256"],
        protect_hosts=["www.example.com"],
    )

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        body = {"test": "test"}
        r = await client.post("/", json=body)
        assert r.status_code == 200
        assert r.json() == body


@pytest.mark.asyncio
async def test_protected_request_fail() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive=receive)
        data = await request.json()
        response = JSONResponse(data)
        await response(scope, receive, send)

    app = EncodedPayloadSignatureMiddleware(
        app, jwt_secret="hello" * 100, jwt_algorithms=["HS256"], protect_hosts=["testserver"]
    )
    with pytest.raises(HTTPException):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            body = {"test": "test"}
            await client.post("/", json=body)


@pytest.mark.asyncio
async def test_protected_request_success() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive=receive)
        data = await request.json()
        response = JSONResponse(data)
        await response(scope, receive, send)

    app = EncodedPayloadSignatureMiddleware(
        app, jwt_secret="hello" * 100, jwt_algorithms=["HS256"], protect_hosts=["testserver"]
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        body = {"test": "test"}
        encoded_body = encode_payload(body, "hello" * 100, "HS256")
        r = await client.post("/", content=encoded_body, headers={"content-type": "application/json"})
        assert r.status_code == 200
        assert r.json() == body


@pytest.mark.asyncio
async def test_protected_request_success_with_charset_content_type() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive=receive)
        data = await request.json()
        response = JSONResponse(data)
        await response(scope, receive, send)

    app = EncodedPayloadSignatureMiddleware(
        app, jwt_secret="hello" * 100, jwt_algorithms=["HS256"], protect_hosts=["testserver"]
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        body = {"test": "test"}
        encoded_body = encode_payload(body, "hello" * 100, "HS256")
        r = await client.post("/", content=encoded_body, headers={"content-type": "application/json; charset=utf-8"})
        assert r.status_code == 200
        assert r.json() == body


@pytest.mark.asyncio
async def test_protected_request_tampered() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive=receive)
        data = await request.json()
        response = JSONResponse(data)
        await response(scope, receive, send)

    app = EncodedPayloadSignatureMiddleware(
        app, jwt_secret="hello" * 100, jwt_algorithms=["HS256"], protect_hosts=["testserver"]
    )
    with pytest.raises(HTTPException):
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            body = {"test": "test"}
            encoded_body = encode_payload_modify(body, "hello" * 100, "HS256")
            await client.post("/", content=encoded_body, headers={"content-type": "application/json"})


@pytest.mark.asyncio
async def test_protected_request_large() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive=receive)
        data = await request.json()
        response = JSONResponse(data)
        await response(scope, receive, send)

    app = EncodedPayloadSignatureMiddleware(
        app, jwt_secret="hello" * 100, jwt_algorithms=["HS256"], protect_hosts=["testserver"]
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        body = await generate_large_data()
        encoded_body = encode_payload(body, "hello" * 100, "HS256")
        await client.post("/", content=encoded_body, headers={"content-type": "application/json"})


@pytest.mark.asyncio
async def test_unprotected_request_large() -> None:
    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        request = Request(scope, receive=receive)
        data = await request.json()
        response = JSONResponse(data)
        await response(scope, receive, send)

    app = EncodedPayloadSignatureMiddleware(
        app, jwt_secret="hello" * 100, jwt_algorithms=["HS256"], protect_hosts=["example.com"]
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        body = await generate_large_data()
        await client.post("/", json=body, headers={"content-type": "application/json"})


async def _receive_through_middleware(messages: list[dict[str, Any]]) -> dict[str, Any]:
    """Run the middleware over raw ASGI messages and return what the app receives."""
    received: list[dict[str, Any]] = []
    pending = iter(messages)

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        received.append(dict(await receive()))

    async def receive() -> dict[str, Any]:
        return next(pending)

    async def send(message: Any) -> None:
        pass

    middleware = EncodedPayloadSignatureMiddleware(app, jwt_secret="hello" * 100, jwt_algorithms=["HS256"])
    scope = {
        "type": "http",
        "method": "POST",
        "path": "/",
        "headers": [(b"host", b"testserver"), (b"content-type", b"application/json")],
    }
    await middleware(scope, receive, send)
    return received[0]


@pytest.mark.asyncio
@pytest.mark.parametrize("chunked", [False, True])
async def test_optional_body_keys_omitted(chunked: bool) -> None:
    body = {"test": "test"}
    token = encode_payload(body, "hello" * 100, "HS256").encode()
    messages: list[dict[str, Any]]
    if chunked:
        messages = [
            {"type": "http.request", "more_body": True},
            {"type": "http.request", "body": token[:10], "more_body": True},
            {"type": "http.request", "body": token[10:]},
        ]
    else:
        messages = [{"type": "http.request", "body": token}]

    message = await _receive_through_middleware(messages)

    assert json.loads(message["body"]) == body
    assert message["more_body"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize("partial", [False, True])
async def test_disconnect_is_forwarded(partial: bool) -> None:
    messages: list[dict[str, Any]] = [{"type": "http.disconnect"}]
    if partial:
        messages.insert(0, {"type": "http.request", "body": b"abc", "more_body": True})

    assert await _receive_through_middleware(messages) == {"type": "http.disconnect"}
