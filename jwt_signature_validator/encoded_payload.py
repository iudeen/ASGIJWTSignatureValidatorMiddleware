# mypy: ignore-errors

import logging
import pathlib
import posixpath
import re
from collections.abc import Sequence
from os import PathLike
from typing import Union

try:
    import jwt
    from jwt.exceptions import (
        DecodeError,
        ExpiredSignatureError,
        InvalidSignatureError,
        MissingRequiredClaimError,
    )
except ImportError:
    logging.warning("pyjwt not found. Run pip install pyjwt")
    jwt = None
    InvalidSignatureError = None
    ExpiredSignatureError = None
    MissingRequiredClaimError = None
    DecodeError = None

try:
    import ujson as json
except ImportError:
    import json

from jwt_signature_validator.datastructures import MutableHeaders
from jwt_signature_validator.exceptions import HTTPException
from jwt_signature_validator.types import Receive, Scope, Send

ENFORCE_DOMAIN_WILDCARD = "Domain wildcard patterns must be like '*.example.com'."
ENFORCE_PATH_PREFIX = "Excluded path patterns must start with '/'."
ENFORCE_PATH_WILDCARD = "Excluded path wildcard patterns must end with '/*' (e.g. '/public/*')."


def _normalize_path(path: str) -> str:
    if not path:
        return ""
    collapsed = re.sub(r"/+", "/", path)
    normalized = posixpath.normpath(collapsed)
    if collapsed.endswith("/") and not normalized.endswith("/"):
        normalized += "/"
    return normalized


class EncodedPayloadSignatureMiddleware:
    def __init__(
        self,
        app,
        jwt_algorithms: list[str],
        protect_hosts: list = None,
        jwt_secret: str | None = None,
        secret_path: Union[str, None, "PathLike[str]"] = None,
        exclude_paths: Sequence[str | re.Pattern[str]] | None = None,
    ):
        self.app = app
        self.protect_hosts = protect_hosts
        if secret_path:
            self.path = pathlib.Path(secret_path)
            if not self.path.is_file():
                raise FileExistsError
            with open(self.path) as secret_path_file:
                self.jwt_secret = secret_path_file.read().rstrip("\r\n")
        else:
            self.jwt_secret = jwt_secret
        self.jwt_algorithms = jwt_algorithms
        self.validate_request_types = ["POST", "PUT", "DELETE"]
        if not self.protect_hosts:
            self.protect_hosts = ["*"]

        for _pattern in self.protect_hosts:
            if "*" in _pattern[1:]:
                raise AssertionError(ENFORCE_DOMAIN_WILDCARD)
            if _pattern.startswith("*") and _pattern != "*":
                if not _pattern.startswith("*."):
                    raise AssertionError(ENFORCE_DOMAIN_WILDCARD)

        self.exclude_paths: tuple[str | re.Pattern[str], ...] = tuple(exclude_paths or ())
        for _path in self.exclude_paths:
            if isinstance(_path, str):
                if not _path.startswith("/"):
                    raise AssertionError(ENFORCE_PATH_PREFIX)
                if "*" in _path and not (_path.endswith("/*") and "*" not in _path[:-1]):
                    raise AssertionError(ENFORCE_PATH_WILDCARD)

    def _is_excluded_path(self, path: str) -> bool:
        if not self.exclude_paths:
            return False
        normalized = _normalize_path(path)
        for pattern in self.exclude_paths:
            if isinstance(pattern, re.Pattern):
                if pattern.match(normalized):
                    return True
            elif pattern.endswith("/*"):
                if normalized.startswith(pattern[:-1]):
                    return True
            elif normalized == pattern:
                return True
        return False

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            """
            this middleware only handles http scope.
            Ignore other ASGI compatible scopes (lifespan and websockets) here.
            """

            return await self.app(scope, receive, send)

        if self._is_excluded_path(scope.get("path", "")):
            return await self.app(scope, receive, send)

        async def decode_jwt(signature):
            try:
                return jwt.decode(signature, self.jwt_secret, algorithms=self.jwt_algorithms)
            except (
                InvalidSignatureError,
                ExpiredSignatureError,
                MissingRequiredClaimError,
                DecodeError,
            ) as inv_exp:
                logging.error(inv_exp)
                raise HTTPException(status_code=403, detail="Payload Tampered or Invalid!")

        async def verify_signature():
            try:
                signature = bytearray()
                more_body = True
                while more_body:
                    receive_ = await receive()
                    if receive_["type"] == "http.disconnect":
                        return receive_
                    # "body" and "more_body" are optional in the ASGI spec
                    signature.extend(receive_.get("body", b""))
                    more_body = receive_.get("more_body", False)

                signature = bytes(signature).decode()
                decoded_signature = await decode_jwt(signature)
                _payload = json.dumps(decoded_signature).encode()
                return {"type": receive_["type"], "body": _payload, "more_body": False}
            except HTTPException:
                raise
            except Exception as e:
                logging.error(e)
                raise HTTPException(
                    status_code=403,
                    detail=f"Unable to authorize payload signature. Error: {e}",
                )

        async def content_type_validation_failed():
            raise HTTPException(status_code=406, detail="Unacceptable Content Type!")

        headers = MutableHeaders(scope=scope)

        content_type = headers.get("content-type")
        if not isinstance(content_type, str):
            content_type = None
        content_media_type = content_type.split(";", 1)[0].strip().lower() if content_type else None

        if content_media_type in ["", None] and scope.get("method", "POST") in self.validate_request_types:
            await self.app(scope, content_type_validation_failed, send)
            return
        elif content_media_type == "application/json":
            host = headers.get("host", "").split(":")[0]
            is_protected_host = False
            for pattern in self.protect_hosts:
                if any(
                    [
                        host == pattern,
                        (pattern.startswith("*") and host.endswith(pattern[1:])),
                    ]
                ):
                    is_protected_host = True
                    break
            if is_protected_host:
                await self.app(scope, verify_signature, send)
                return
        await self.app(scope, receive, send)
