import re

import pytest
from flask import Flask

from tests.app.conftest import DEMO_PASSWORD, AppFactory, SignIn

EMAIL = "amira@harbour.example"


@pytest.mark.parametrize("path", ["/invoices", "/invoices/1"])
def test_invoices_require_login(app: Flask, path: str) -> None:
    response = app.test_client().get(path)

    assert response.status_code == 302
    assert response.location == "/login"


def test_login_sets_a_hardened_session_cookie(app: Flask) -> None:
    response = app.test_client().post("/login", data={"email": EMAIL, "password": DEMO_PASSWORD})

    assert response.location == "/invoices"
    cookie = response.headers["Set-Cookie"]
    assert "Secure" in cookie
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie


@pytest.mark.parametrize(
    ("email", "password"), [(EMAIL, "wrong"), ("nobody@harbour.example", DEMO_PASSWORD), ("", "")]
)
def test_bad_credentials_are_rejected(app: Flask, email: str, password: str) -> None:
    client = app.test_client()

    response = client.post("/login", data={"email": email, "password": password})

    assert response.status_code == 401
    assert "Email or password is incorrect." in response.text
    assert client.get("/invoices").status_code == 302


def test_nobody_can_sign_in_without_a_demo_password(make_app: AppFactory) -> None:
    client = make_app(DEMO_PASSWORD=None).test_client()

    for guess in ("", "None"):
        response = client.post("/login", data={"email": EMAIL, "password": guess})
        assert response.status_code == 401


def test_logout_ends_the_session(app: Flask, sign_in: SignIn) -> None:
    client = sign_in(app, EMAIL)

    client.post("/logout")

    assert client.get("/invoices").location == "/login"


@pytest.mark.parametrize("path", ["/login", "/logout", "/invoices/1/notes"])
def test_posts_without_a_csrf_token_are_rejected(make_app: AppFactory, path: str) -> None:
    response = make_app(WTF_CSRF_ENABLED=True).test_client().post(path)

    assert response.status_code == 400
    assert "CSRF" in response.text


def test_login_form_works_with_csrf_enabled(make_app: AppFactory) -> None:
    client = make_app(WTF_CSRF_ENABLED=True).test_client()
    token = re.search(r'name="csrf_token" value="([^"]+)"', client.get("/login").text)
    assert token is not None

    response = client.post(
        "/login", data={"email": EMAIL, "password": DEMO_PASSWORD, "csrf_token": token[1]}
    )

    assert response.location == "/invoices"
