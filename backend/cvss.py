"""CVSS v3.1 base scores, computed from a vector per the FIRST specification.

https://www.first.org/cvss/v3.1/specification-document (section 7 and Appendix A).
"""
import math
from typing import Dict

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
# Privileges Required weighs more when the scope changes.
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def roundup(value: float) -> float:
    """The smallest number with one decimal place that is >= value (Appendix A, floating-point safe)."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def vector_string(metrics: Dict[str, str]) -> str:
    return "CVSS:3.1/" + "/".join(f"{m}:{metrics[m]}" for m in METRICS)


def parse_vector(vector: str) -> Dict[str, str]:
    parts = vector.split("/")
    if not parts or parts[0] != "CVSS:3.1":
        raise ValueError(f"Not a CVSS 3.1 vector: {vector}")
    metrics = dict(part.split(":", 1) for part in parts[1:])
    if set(metrics) != set(METRICS):
        raise ValueError(f"Vector must set exactly {METRICS}: {vector}")
    return metrics


def base_score(metrics: Dict[str, str]) -> float:
    scope = metrics["S"]
    iss = 1 - ((1 - _WEIGHTS["C"][metrics["C"]]) * (1 - _WEIGHTS["I"][metrics["I"]]) * (1 - _WEIGHTS["A"][metrics["A"]]))
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    exploitability = (8.22 * _WEIGHTS["AV"][metrics["AV"]] * _WEIGHTS["AC"][metrics["AC"]]
                      * _PR[scope][metrics["PR"]] * _WEIGHTS["UI"][metrics["UI"]])
    if impact <= 0:
        return 0.0
    if scope == "U":
        return roundup(min(impact + exploitability, 10))
    return roundup(min(1.08 * (impact + exploitability), 10))


def rating(score: float) -> str:
    """The qualitative severity rating of a base score."""
    if score == 0:
        return "none"
    if score < 4.0:
        return "low"
    if score < 7.0:
        return "medium"
    if score < 9.0:
        return "high"
    return "critical"


def score(metrics: Dict[str, str]) -> Dict[str, object]:
    value = base_score(metrics)
    return {"vector": vector_string(metrics), "score": value, "rating": rating(value)}
