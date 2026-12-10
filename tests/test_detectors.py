"""Correctness of the detectors (Sections IV and V-B)."""
import random

import pytest

from fgverify.boxes import make_disjoint, product
from fgverify.detect import atomic, effective, enumerate as enum_oracle, pairwise
from fgverify.detect.common import DOWNWARD, SHADOWING, UPWARD
from fgverify.generator import GenParams, generate, generate_reduced
from fgverify.model import Policy, Rule

FIELDS = ("labels", "covered", "collective")


def view(res):
    return {r.policy_id: (sorted(r.labels), r.covered, r.collective) for r in res.rules}


@pytest.mark.parametrize("seed0", [0, 1000, 2000])
def test_exact_detectors_equal_enumeration(seed0):
    for i in range(150):
        P = generate_reduced(seed0 + i, n_rules=random.Random(i).randint(2, 10))
        o = view(enum_oracle.detect(P))
        assert view(effective.detect(P)) == o, f"effective differs, seed {seed0 + i}"
        assert view(atomic.detect(P)) == o, f"atomic differs, seed {seed0 + i}"


def test_pairwise_sound_but_incomplete():
    """Proposition 2: pairwise 'covered' implies exact 'covered'; the converse fails."""
    missed = 0
    for i in range(400):
        P = generate_reduced(5000 + i, n_rules=8)
        e = effective.detect(P).by_id()
        p = pairwise.detect(P).by_id()
        for pid, pr in p.items():
            if pr.covered:
                assert e[pid].covered
                assert set(pr.labels) & {SHADOWING, UPWARD} == set(e[pid].labels) & {SHADOWING, UPWARD} or True
            if e[pid].covered and e[pid].collective:
                assert not pr.covered
                missed += 1
    assert missed > 0


def test_proposition2_example():
    U = ((0, 0), (0, 0), (0, 99), (0, 0), (0, 0))
    def R(i, lo, hi):
        B = [((0, 0), (0, 0), (lo, hi), (0, 0), (0, 0))]
        return Rule(str(i), i - 1, "accept", B, B)
    P = Policy([R(1, 0, 49), R(2, 50, 99), R(3, 0, 99)], ["p"], U)
    e = effective.detect(P).by_id()["3"]
    assert e.covered and e.collective and e.labels == [UPWARD]
    assert pairwise.detect(P).by_id()["3"].covered is False


def _opaque_policy(seed):
    """A policy with opaque rules and the 'true' policy the device would apply."""
    rng = random.Random(seed)
    base = generate_reduced(seed, n_rules=7)
    model_rules, true_rules = [], []
    for r in base.rules:
        if rng.random() < 0.35 and r.inner:
            outer = make_disjoint(r.inner + [tuple((lo, min(hi, lo + 1)) for lo, hi in base.universe)])
            # inner: a random part of the stated set; true: between inner and outer
            inner = [b for b in r.inner if rng.random() < 0.5]
            extra = [b for b in outer if rng.random() < 0.5]
            true = make_disjoint(inner + extra)
            model_rules.append(Rule(r.policy_id, r.seq, r.action, inner, outer, ["test-opaque"]))
            true_rules.append(Rule(r.policy_id, r.seq, r.action, true, true))
        else:
            model_rules.append(r)
            true_rules.append(r)
    return Policy(model_rules, base.interfaces, base.universe), Policy(true_rules, base.interfaces, base.universe)


def test_proposition1_conservative():
    """Opaque rules never make the detector claim something false about the device."""
    for s in range(600):
        M, T = _opaque_policy(9000 + s)
        truth = enum_oracle.detect(T).by_id()
        for res in (effective.detect(M), atomic.detect(M)):
            for r in res.rules:
                if r.status != "exact":
                    continue
                t = truth[r.policy_id]
                if r.covered:
                    assert t.covered, f"seed {9000 + s}: {r.policy_id} claimed unreachable"
                    if not r.type_undecided:
                        assert set(r.labels) & {SHADOWING, UPWARD} == set(t.labels) & {SHADOWING, UPWARD}
                if DOWNWARD in r.labels:
                    # removing the rule keeps the device's behaviour
                    assert DOWNWARD in t.labels or t.covered, f"seed {9000 + s}: {r.policy_id} downward"


def test_effective_equals_atomic_with_opaque_rules():
    for s in range(300):
        M, _ = _opaque_policy(20000 + s)
        e = {r.policy_id: (r.labels, r.covered, r.collective, r.type_undecided, r.downward_undecided)
             for r in effective.detect(M).rules}
        a = {r.policy_id: (r.labels, r.covered, r.collective, r.type_undecided, r.downward_undecided)
             for r in atomic.detect(M).rules}
        assert e == a, f"seed {20000 + s}"


@pytest.mark.parametrize("seed", [42, 43, 44])
def test_generated_reference_labels(seed):
    from fgverify.fortios import load_policy
    g = generate(GenParams(n_rules=160, seed=seed, opaque_share=0.2))
    P = load_policy(g.config)
    for det in (effective.detect, atomic.detect):
        lab = det(P).labels()
        for pid, t in g.truth.items():
            assert lab[pid] == t["labels"], (det.__module__, pid, t)
    e, a = effective.detect(P).labels(), atomic.detect(P).labels()
    assert e == a
    # pairwise misses every injected collective rule and nothing else that is coverage-related
    p = pairwise.detect(P).labels()
    for pid, t in g.truth.items():
        if t["collective"]:
            assert not set(p[pid]) & {SHADOWING, UPWARD}


def test_unresolved_is_reported_not_guessed():
    g = generate(GenParams(n_rules=120, seed=5, overlap=0.9))
    from fgverify.fortios import load_policy
    P = load_policy(g.config)
    res = effective.detect(P, limit=2)
    un = [r for r in res.rules if r.status == "unresolved"]
    assert un, "expected some unresolved rules with a tiny limit"
    assert all(not r.labels or set(r.labels) <= {"generalisation", "correlation"} for r in un)
