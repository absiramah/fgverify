"""Anomaly detectors: exact (effective regions), pairwise baseline, atomic predicates, enumeration."""
from . import atomic, effective, enumerate, pairwise  # noqa: F401
from .common import TYPES, DetectionResult, RuleResult  # noqa: F401

DETECTORS = {
    "effective": effective.detect,
    "pairwise": pairwise.detect,
    "atomic": atomic.detect,
}
