from __future__ import annotations

from dataclasses import dataclass


@dataclass
class Signal:
    """One piece of evidence. `weight` is the probability-like strength in [0,1]."""
    category: str      # url | header | content | attachment | ml
    name: str
    weight: float
    detail: str

    @property
    def severity(self) -> str:
        return "high" if self.weight >= 0.55 else "medium" if self.weight >= 0.3 else "low" if self.weight > 0 else "info"

    def to_dict(self) -> dict:
        return {"category": self.category, "name": self.name, "weight": round(self.weight, 3),
                "severity": self.severity, "detail": self.detail}


def noisy_or(weights) -> float:
    """Combine independent evidence: P(phish) = 1 - prod(1 - w_i)."""
    p = 1.0
    for w in weights:
        p *= 1.0 - max(0.0, min(1.0, w))
    return 1.0 - p
