import secrets
from collections.abc import Callable
from pathlib import Path

import pytest
from flask import Flask
from flask.testing import FlaskClient

from invoice_portal import create_app

type AppFactory = Callable[..., Flask]
type SignIn = Callable[[Flask, str], FlaskClient]

DEMO_PASSWORD = secrets.token_hex(16)


@pytest.fixture
def make_app(tmp_path: Path) -> AppFactory:
    def make(**config: object) -> Flask:
        defaults: dict[str, object] = {
            "DATABASE": str(tmp_path / "portal.db"),
            "DEMO_PASSWORD": DEMO_PASSWORD,
            "PAYMENT_SIGNING_KEY": secrets.token_hex(32),
            "TESTING": True,
            "WTF_CSRF_ENABLED": False,
        }
        return create_app(defaults | config)

    return make


@pytest.fixture
def app(make_app: AppFactory) -> Flask:
    return make_app()


@pytest.fixture
def sign_in() -> SignIn:
    def sign_in(app: Flask, email: str) -> FlaskClient:
        client = app.test_client()
        response = client.post("/login", data={"email": email, "password": DEMO_PASSWORD})
        assert response.status_code == 302
        return client

    return sign_in


@pytest.fixture
def harbour(app: Flask, sign_in: SignIn) -> FlaskClient:
    return sign_in(app, "amira@harbour.example")
