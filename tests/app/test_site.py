from flask import Flask

from tests.app.conftest import AppFactory


def test_healthz(app: Flask) -> None:
    response = app.test_client().get("/healthz")

    assert response.status_code == 200
    assert response.json == {"status": "ok"}


def test_home_leads_to_invoices(app: Flask) -> None:
    assert app.test_client().get("/").location == "/invoices"


def test_security_headers_are_set(app: Flask) -> None:
    headers = app.test_client().get("/login").headers

    assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Cache-Control"] == "no-store"


def test_restart_keeps_existing_data(make_app: AppFactory) -> None:
    make_app()

    assert make_app().test_client().get("/healthz").status_code == 200
