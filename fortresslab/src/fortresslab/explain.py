"""Local additive-model explanations using supplied coefficients."""
from __future__ import annotations

import math
from typing import Any

from .core import finite_number


def explain_linear_model(model: dict[str, Any]) -> dict[str, Any]:
    weights = model.get("weights")
    features = model.get("features")
    if not isinstance(weights, dict) or not isinstance(features, dict) or not weights:
        raise ValueError("Model JSON requires non-empty 'weights' and 'features' objects")
    unknown = sorted(set(features) - set(weights))
    if unknown:
        raise ValueError("Features without model weights: " + ", ".join(unknown))
    intercept = finite_number(model.get("intercept", 0), "intercept")
    contributions = []
    total = intercept
    for name in sorted(weights):
        weight = finite_number(weights[name], f"weight.{name}")
        value = finite_number(features.get(name, 0), f"feature.{name}")
        contribution = weight * value
        total += contribution
        contributions.append({"feature": name, "value": value, "weight": weight, "contribution": contribution})
    if total >= 0:
        probability = 1.0 / (1.0 + math.exp(-min(total, 700)))
    else:
        exp_total = math.exp(max(total, -700))
        probability = exp_total / (1.0 + exp_total)
    contributions.sort(key=lambda item: abs(item["contribution"]), reverse=True)
    return {
        "linear_score": total,
        "probability_like_score": probability,
        "intercept": intercept,
        "contributions": contributions,
        "method": "exact additive contributions for the supplied linear-logit model",
        "warning": "Only valid for the supplied coefficients and feature values; not a model-agnostic explanation.",
    }
