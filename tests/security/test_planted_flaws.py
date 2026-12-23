import hashlib
import hmac
import re
import secrets
from html import unescape

import pytest
from flask.testing import FlaskClient

from tests.app.conftest import AppFactory, SignIn


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="Planted flaw 1: SQL injection in the /invoices search",
)
def test_search_cannot_reach_another_customers_invoices(harbour: FlaskClient) -> None:
    response = harbour.get("/invoices", query_string={"q": "%' OR 1=1 --"})

    assert response.status_code == 200
    assert "LL-2001" not in response.text


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="Planted flaw 2: stored XSS in invoice notes",
)
def test_note_markup_is_escaped(harbour: FlaskClient) -> None:
    harbour.post("/invoices/3/notes", data={"body": "<script>alert(1)</script>"})

    page = harbour.get("/invoices/3").text

    assert "<script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page


def test_payment_links_are_signed_with_the_configured_key(
    make_app: AppFactory, sign_in: SignIn
) -> None:
    configured = secrets.token_hex(32)
    client = sign_in(make_app(PAYMENT_SIGNING_KEY=configured), "amira@harbour.example")

    link = re.search(r"checkout\?(.+)&signature=(\w+)", unescape(client.get("/invoices/2").text))

    assert link is not None
    expected = hmac.new(configured.encode(), link[1].encode(), hashlib.sha256).hexdigest()
    assert link[2] == expected


@pytest.mark.parametrize("key", [None, "", 12345])
def test_app_refuses_to_start_without_a_signing_key(make_app: AppFactory, key: object) -> None:
    with pytest.raises(RuntimeError, match="PAYMENT_SIGNING_KEY"):
        make_app(PAYMENT_SIGNING_KEY=key)
