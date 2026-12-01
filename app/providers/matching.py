from __future__ import annotations

from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Any

MATCH_RESULTS = {
    "MATCHED",
    "PENDING",
    "NOT_FOUND",
    "AMOUNT_MISMATCH",
    "DUPLICATE",
    "INVALID_TRANSACTION",
    "WRONG_RECEIVER",
    "EXPIRED",
}


def match_transaction(
    expected: dict[str, Any],
    observed: dict[str, Any] | None,
    *,
    now: datetime | None = None,
    duplicate: bool = False,
) -> str:
    if observed is None:
        return "NOT_FOUND"
    if duplicate:
        return "DUPLICATE"

    current_time = now or datetime.now(timezone.utc)
    expiry = expected.get("expires_at")
    if expiry:
        try:
            if datetime.fromisoformat(str(expiry).replace("Z", "+00:00")) <= current_time:
                return "EXPIRED"
        except ValueError:
            return "INVALID_TRANSACTION"

    transaction_id = observed.get("transaction_id")
    if not isinstance(transaction_id, str) or not transaction_id.strip():
        return "INVALID_TRANSACTION"
    expected_id = expected.get("transaction_id")
    if not isinstance(expected_id, str) or not expected_id.strip():
        return "INVALID_TRANSACTION"
    if transaction_id != expected_id:
        return "NOT_FOUND"

    if observed.get("confirmed") is False:
        return "PENDING"
    try:
        amount = Decimal(str(observed["amount"]))
        expected_amount = Decimal(str(expected["amount"]))
        if not amount.is_finite() or not expected_amount.is_finite() or amount <= 0 or expected_amount <= 0:
            return "INVALID_TRANSACTION"
    except (KeyError, InvalidOperation, TypeError, ValueError):
        return "INVALID_TRANSACTION"
    if amount != expected_amount:
        return "AMOUNT_MISMATCH"

    receiver = observed.get("receiver")
    expected_receiver = expected.get("receiver")
    if not isinstance(receiver, str) or not receiver.strip() or not isinstance(expected_receiver, str) or not expected_receiver.strip():
        return "INVALID_TRANSACTION"
    if receiver.strip().casefold() != expected_receiver.strip().casefold():
        return "WRONG_RECEIVER"
    if observed.get("trusted_source") is not True:
        return "PENDING"
    return "MATCHED"
