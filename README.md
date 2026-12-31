<h1 align="center">
    <strong>JWT Signature Validator</strong>
</h1>
<p align="center">
    <a href="https://github.com/iudeen/jwt-signature-validator" target="_blank">
        <img src="https://img.shields.io/github/last-commit/iudeen/ASGIJWTSignatureValidatorMiddleware" alt="Latest Commit">
    </a>
        <img src="https://img.shields.io/github/workflow/status/iudeen/ASGIJWTSignatureValidatorMiddleware/CI">
        <img src="https://img.shields.io/codecov/c/github/iudeen/jwt-signature-validator">
    <br />
    <a href="https://pypi.org/project/jwt-signature-validator" target="_blank">
        <img src="https://img.shields.io/pypi/v/jwt-signature-validator" alt="Package version">
    </a>
    <img src="https://img.shields.io/pypi/pyversions/jwt-signature-validator">
    <img src="https://img.shields.io/github/license/iudeen/ASGIJWTSignatureValidatorMiddleware">
</p>

JWT Signature Validator is a pure ASGI middleware that checks that a JSON payload hasn't been changed since it was signed. It works with ASGI frameworks such as FastAPI and Starlette.

## Why use it?

Anyone can open the browser's dev tools, or a proxy, and edit a JSON request before it reaches your API:

```json
{"item": "book", "price": 20}   →   {"item": "book", "price": 1}
```

This is still valid JSON with the right types, so schema validation accepts it.

With this middleware, the client sends the payload as a signed [JWT](https://jwt.io/introduction) instead of plain JSON. If a single character changes, the signature no longer matches and the request is rejected. Your endpoints don't change: they still receive ordinary JSON.

## How it works

1. The payload is signed as a JWT with a secret key.
2. The client sends the JWT as the raw request body, with `Content-Type: application/json`.
3. The middleware verifies the signature when your app reads the body.
4. If it is valid, your endpoint receives the decoded JSON. If not, the client gets a `403`.

## Installation

```bash
pip install jwt-signature-validator
```

## Usage

```python
import os

from fastapi import FastAPI
from jwt_signature_validator import EncodedPayloadSignatureMiddleware
from pydantic import BaseModel

app = FastAPI()

app.add_middleware(
    EncodedPayloadSignatureMiddleware,
    jwt_secret=os.environ["JWT_SECRET"],
    jwt_algorithms=["HS256"],
    protect_hosts=["*"],
)


class Order(BaseModel):
    item: str
    price: int


@app.post("/orders")
def create_order(order: Order):
    return order
```

Use a long random secret, for example from `openssl rand -hex 32`.

### Options

| Option | Description |
|---|---|
| `jwt_algorithms` | Required. List of accepted algorithms, e.g. `["HS256"]`. |
| `jwt_secret` | Key used to verify the signature. For algorithms such as `RS256`, this is the public key in PEM format. |
| `secret_path` | Path to a file containing the key. Used instead of `jwt_secret` when both are set. |
| `protect_hosts` | Hosts whose requests are verified, e.g. `["api.example.com", "*.example.com"]`. Defaults to `["*"]`, meaning all hosts. |
| `exclude_paths` | Optional list of route paths to skip signature and `Content-Type` validation, e.g. `["/webhooks/stripe", "/public/*", re.compile(r"^/api/v\d+/open/.*$")]`. Exact paths, trailing `/*` prefix wildcards, and compiled `re.Pattern` objects are supported. |

## Example: a UI that can't tamper with the payload

In this example, a shop's UI shows a price and then places an order. The user must not be able to change the price on the way.

The key point is that **your server signs the payload, not the browser**. The UI only passes the signed payload along, so it never sees the secret.

**1. The server signs the values.** Add this endpoint to the app above:

```python
import time

import jwt

PRICES = {"book": 20, "pen": 2}


@app.get("/quote/{item}")
def quote(item: str):
    order = {"item": item, "price": PRICES[item]}
    token = jwt.encode({**order, "exp": int(time.time()) + 300}, os.environ["JWT_SECRET"], algorithm="HS256")
    return {"order": order, "token": token}
```

`exp` makes the signed payload expire, here after 5 minutes.

**2. The UI shows the order and sends the token back unchanged:**

```js
const { order, token } = await (await fetch("/quote/book")).json();

showPrice(order.price); // your own UI code

const response = await fetch("/orders", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: token, // the raw token, not JSON.stringify(token)
});

if (response.status === 403) {
  // The payload was changed, or it has expired
}
```

If the user edits the token, or sends plain JSON with their own price, the API responds with:

```json
{"detail": "Payload Tampered or Invalid!"}
```

### Signing in the browser

If the payload is something the user types in, such as a form, the UI can sign it itself, for example with [jose](https://github.com/panva/jose):

```js
import { SignJWT } from "jose";

const token = await new SignJWT({ item: "book", price: 20 })
  .setProtectedHeader({ alg: "HS256" })
  .setExpirationTime("5m")
  .sign(new TextEncoder().encode(secret));
```

> [!WARNING]
> Anything in browser code can be read by the user, including `secret`. Signing in the browser detects changes made after signing, but it can't stop a determined user from signing a payload of their own. For values the user must not control, sign on the server as shown above.

## Good to know

- **Signed is not encrypted.** Anyone can read a JWT's contents. Use HTTPS, and don't put secrets in the payload.
- **A token can be sent more than once** until it expires. If that matters, include a unique ID in the payload and reject repeats in your app.
- **The payload must be a JSON object**, not a list or a plain value.
- **Some field names have a special meaning in JWTs:** `exp`, `nbf`, `iat`, `iss`, `sub`, `aud` and `jti`. Avoid using them for your own data. For example, payloads containing `aud` are rejected.
- **Only `application/json` requests are verified**, and only when your endpoint reads the body. Other content types are passed through unchanged.
- **`POST`, `PUT` and `DELETE` requests need a `Content-Type` header.** Without one, reading the body gives a `406`.
- **The `403` and `406` responses rely on FastAPI being installed.** Without it, the middleware raises a plain exception instead.

## License

This project is licensed under the terms of the MIT license.
