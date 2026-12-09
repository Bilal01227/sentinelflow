"""Explainable transaction-risk triage; not a bank-grade fraud model."""
from __future__ import annotations

from typing import Any

from .core import finite_number


RULES = (
    ("high_amount", 5000.0, 20, "Transaction amount exceeds the review threshold"),
    ("high_velocity", 5.0, 20, "Five or more recent transactions in one hour"),
    ("repeated_failures", 5.0, 15, "Repeated failed authentication attempts"),
    ("new_device", 1.0, 10, "Transaction uses a device not previously seen"),
    ("country_change", 1.0, 15, "Transaction country differs from the recent account pattern"),
    ("new_account", 3.0, 10, "Account is less than three days old"),
    ("rapid_repeat", 1.0, 10, "Transaction follows another transaction within one minute"),
)


def score_transaction(transaction: dict[str, Any]) -> dict[str, Any]:
    amount = finite_number(transaction.get("amount", 0), "amount")
    if amount < 0:
        raise ValueError("amount cannot be negative")
    checks = {
        "high_amount": amount > 5000,
        "high_velocity": finite_number(transaction.get("transactions_1h", 0), "transactions_1h") >= 5,
        "repeated_failures": finite_number(transaction.get("failed_attempts_24h", 0), "failed_attempts_24h") >= 5,
        "new_device": bool(transaction.get("new_device", False)),
        "country_change": bool(transaction.get("country_change", False)),
        "new_account": finite_number(transaction.get("account_age_days", 999), "account_age_days") < 3,
        "rapid_repeat": finite_number(transaction.get("minutes_since_previous", 999), "minutes_since_previous") < 1,
    }
    contributions = []
    for rule_id, _threshold, points, explanation in RULES:
        if checks[rule_id]:
            contributions.append({"signal": rule_id, "points": points, "reason": explanation})
    risk_score = min(100, sum(item["points"] for item in contributions))
    return {
        "transaction_id": str(transaction.get("transaction_id", "")),
        "risk_score": risk_score,
        "decision": "REVIEW" if risk_score >= 50 else "NO_RULE_TRIGGERED",
        "signals": contributions,
        "explanation": " | ".join(item["reason"] for item in contributions) or "No configured risk rule fired.",
        "model_type": "transparent_rules_not_trained_machine_learning",
    }


def score_transactions(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [score_transaction(row) for row in rows]
