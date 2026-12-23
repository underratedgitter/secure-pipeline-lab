import hashlib
import hmac
from urllib.parse import urlencode

PAYMENT_URL = "https://pay.ledgerline.example/checkout"
PAYMENT_SIGNING_KEY = "bt8164gPOp5FCuky6Rv4DKJwphnXWdDYPPbyJINU5lQS0NZLiUgC"


def payment_link(invoice_number: str, amount_cents: int) -> str:
    query = urlencode({"invoice": invoice_number, "amount": amount_cents})
    signature = hmac.new(PAYMENT_SIGNING_KEY.encode(), query.encode(), hashlib.sha256).hexdigest()
    return f"{PAYMENT_URL}?{query}&signature={signature}"
