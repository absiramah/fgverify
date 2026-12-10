import random

from fgverify.boxes import (box_intersect, box_subtract, box_volume, make_disjoint, normalise, subtract_many,
                            volume, boxset_contains_point)


def rbox(rng, hi=6):
    b = []
    for _ in range(5):
        a, c = rng.randint(0, hi), rng.randint(0, hi)
        b.append((min(a, c), max(a, c)))
    return tuple(b)


def test_normalise_merges_adjacent():
    assert normalise([(5, 7), (1, 2), (3, 4), (10, 9)]) == [(1, 7)]


def test_subtract_volume_identity():
    rng = random.Random(0)
    for _ in range(2000):
        a, b = rbox(rng), rbox(rng)
        inter = box_intersect(a, b)
        pieces = box_subtract(a, b)
        assert volume(pieces) == box_volume(a) - (box_volume(inter) if inter else 0)
        # pieces are disjoint and avoid b
        for i, p in enumerate(pieces):
            assert box_intersect(p, b) is None
            for q in pieces[i + 1:]:
                assert box_intersect(p, q) is None


def test_make_disjoint_preserves_points():
    rng = random.Random(1)
    for _ in range(200):
        bs = [rbox(rng, 3) for _ in range(rng.randint(1, 5))]
        d = make_disjoint(bs)
        for p in [tuple(rng.randint(0, 3) for _ in range(5)) for _ in range(50)]:
            assert boxset_contains_point(bs, p) == boxset_contains_point(d, p)
        assert volume(d) == len({p for b in d for p in __import__('itertools').product(*[range(lo, hi + 1) for lo, hi in b])})


def test_subtract_many_limit():
    import pytest
    from fgverify.boxes import BoxLimitExceeded
    big = ((0, 100),) * 5
    cutters = [((i, i),) * 5 for i in range(1, 99, 7)]
    with pytest.raises(BoxLimitExceeded):
        subtract_many([big], cutters, limit=20)
