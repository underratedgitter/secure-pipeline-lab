import pytest
from flask import Flask
from flask.testing import FlaskClient

from tests.app.conftest import SignIn


def test_customers_see_only_their_own_invoices(app: Flask, sign_in: SignIn) -> None:
    harbour = sign_in(app, "amira@harbour.example").get("/invoices").text
    pinewood = sign_in(app, "lena@pinewood.example").get("/invoices").text

    assert "LL-1001" in harbour
    assert "LL-2001" not in harbour
    assert "LL-2001" in pinewood
    assert "LL-1001" not in pinewood


def test_search_filters_by_description(harbour: FlaskClient) -> None:
    page = harbour.get("/invoices", query_string={"q": "grinder"}).text

    assert "LL-1003" in page
    assert "LL-1001" not in page


def test_search_without_matches(harbour: FlaskClient) -> None:
    page = harbour.get("/invoices", query_string={"q": "submarine"}).text

    assert "No invoices match your search." in page


def test_due_invoice_shows_details_and_payment_link(harbour: FlaskClient) -> None:
    page = harbour.get("/invoices/2").text

    assert "£1,240.00" in page
    assert "https://pay.ledgerline.example/checkout?invoice=LL-1002&amp;amount=124000" in page


def test_paid_invoice_has_no_payment_link(harbour: FlaskClient) -> None:
    assert "Pay invoice" not in harbour.get("/invoices/1").text


@pytest.mark.parametrize("invoice_id", [4, 999])
def test_other_and_missing_invoices_are_not_found(harbour: FlaskClient, invoice_id: int) -> None:
    assert harbour.get(f"/invoices/{invoice_id}").status_code == 404
    response = harbour.post(f"/invoices/{invoice_id}/notes", data={"body": "Hello"})
    assert response.status_code == 404


def test_note_is_visible_to_colleagues(app: Flask, sign_in: SignIn) -> None:
    author = sign_in(app, "amira@harbour.example")
    colleague = sign_in(app, "jonas@harbour.example")

    response = author.post("/invoices/3/notes", data={"body": "Approved for payment"})

    assert response.location == "/invoices/3"
    page = colleague.get("/invoices/3").text
    assert "Approved for payment" in page
    assert "Amira Haddad" in page


@pytest.mark.parametrize("body", ["", "   ", "x" * 2001])
def test_invalid_notes_are_rejected(harbour: FlaskClient, body: str) -> None:
    assert harbour.post("/invoices/3/notes", data={"body": body}).status_code == 400
    assert "No notes yet." in harbour.get("/invoices/3").text
