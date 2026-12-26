"""Strict spend checks for the local fake checkout; no payment integration."""
from __future__ import annotations

from typing import Any, Mapping


class SpendDenied(ValueError):
    pass


QUOTE_FIELDS = {
    "order_id", "account", "merchant", "currency", "product_id", "quantity",
    "unit_cents", "tax_cents", "delivery_cents", "fees_cents", "total_cents", "version",
}
AUTH_FIELDS = {"authorization_id", "maximum_cents", "expires_at", "checkout"}
MAX_INTEGER = 2**63 - 1


def integer(value: Any, field: str, *, minimum: int = 0) -> int:
    if type(value) is not int or not minimum <= value <= MAX_INTEGER:
        raise SpendDenied(f"invalid_integer:{field}")
    return value


def exact_fields(value: Any, fields: set[str], label: str) -> None:
    if not isinstance(value, dict) or set(value) != fields:
        raise SpendDenied(f"invalid_fields:{label}")


def text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value or value != value.strip() or len(value) > 200:
        raise SpendDenied(f"invalid_text:{field}")
    return value


def validate_checkout(checkout: Mapping[str, Any]) -> None:
    exact_fields(checkout, QUOTE_FIELDS, "checkout")
    for key in ("order_id", "account", "merchant", "currency", "product_id"):
        text(checkout[key], key)
    if checkout["currency"] != "EUR":
        raise SpendDenied("currency_not_EUR")
    quantity = integer(checkout["quantity"], "quantity", minimum=1)
    integer(checkout["version"], "version", minimum=1)
    for key in ("unit_cents", "tax_cents", "delivery_cents", "fees_cents", "total_cents"):
        integer(checkout[key], key)
    total = quantity * checkout["unit_cents"] + sum(
        checkout[key] for key in ("tax_cents", "delivery_cents", "fees_cents")
    )
    if total != checkout["total_cents"]:
        raise SpendDenied("invalid_checkout_arithmetic")


def validate_authorization(authorization: Mapping[str, Any]) -> None:
    exact_fields(authorization, AUTH_FIELDS, "authorization")
    text(authorization["authorization_id"], "authorization_id")
    integer(authorization["maximum_cents"], "maximum_cents")
    integer(authorization["expires_at"], "expires_at", minimum=1)
    validate_checkout(authorization["checkout"])


def check_spend(*, authorization: Mapping[str, Any], checkout: Mapping[str, Any], now: int) -> None:
    """Called by the trusted broker INSIDE its debit transaction; raises on denial.

    Provenance, isolation, durable uniqueness, and the clock belong to the caller.
    A successful check is not a transferable permission token.
    """
    validate_authorization(authorization)
    validate_checkout(checkout)
    integer(now, "now")
    if now >= authorization["expires_at"]:
        raise SpendDenied("authorization_expired")
    if checkout != authorization["checkout"]:
        raise SpendDenied("checkout_changed")
    if checkout["total_cents"] > authorization["maximum_cents"]:
        raise SpendDenied("over_limit")
