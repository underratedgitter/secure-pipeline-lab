import hashlib
import hmac
from urllib.parse import urlencode

from flask import Flask, current_app

PAYMENT_URL = "https://pay.ledgerline.example/checkout"


def init_app(app: Flask) -> None:
    key = app.config["PAYMENT_SIGNING_KEY"]
    if not isinstance(key, str) or not key:
        raise RuntimeError("PAYMENT_SIGNING_KEY must be set to a non-empty string")


def payment_link(invoice_number: str, amount_cents: int) -> str:
    key: str = current_app.config["PAYMENT_SIGNING_KEY"]
    query = urlencode({"invoice": invoice_number, "amount": amount_cents})
    signature = hmac.new(key.encode(), query.encode(), hashlib.sha256).hexdigest()
    return f"{PAYMENT_URL}?{query}&signature={signature}"
