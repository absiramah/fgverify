"""Figure 2: running time against policy size, one line per detector (log-log).

Readable in black and white: each method has its own line style and marker;
the shaded band shows the minimum and maximum over seeds, the line the median.
"""
from __future__ import annotations

import csv
from collections import defaultdict

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

STYLE = {
    "effective": dict(ls="-", marker="o", color="black", band="0.55", label="Effective regions"),
    "atomic": dict(ls="-.", marker="^", color="0.30", band="0.70", label="Atomic predicates"),
    "pairwise": dict(ls="--", marker="s", color="0.50", band="0.80", label="Pairwise"),
}
LABELS_AR = {"effective": "المناطق الفعّالة", "atomic": "المسندات الذرية", "pairwise": "الكشف الزوجي",
             "x": "عدد القواعد", "y": "زمن التشغيل (ثانية)"}
LABELS_EN = {"x": "Number of rules", "y": "Running time (s)"}


def _ar(text: str) -> str:
    """Arabic text for matplotlib: 3.11+ shapes and orders it natively; older
    versions need arabic-reshaper + python-bidi (extra 'arabic')."""
    major, minor = (int(x) for x in matplotlib.__version__.split(".")[:2])
    if (major, minor) >= (3, 11):
        return text
    try:
        import arabic_reshaper
        from bidi.algorithm import get_display
    except ImportError as exc:
        raise SystemExit("Arabic labels need matplotlib >= 3.11 or: pip install -e '.[arabic]'") from exc
    return get_display(arabic_reshaper.reshape(text))


def fig2(runs_csv: str, out_path: str, lang: str = "en") -> str:
    data = defaultdict(lambda: defaultdict(list))
    for r in csv.DictReader(open(runs_csv, encoding="utf-8")):
        if r["ok"] == "True" and not r["failed"] and r["time_s"]:
            data[r["method"]][int(r["n_rules"])].append(float(r["time_s"]))
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 8, "pdf.fonttype": 42})
    fig, ax = plt.subplots(figsize=(3.45, 2.3))
    for m in ("effective", "atomic", "pairwise"):
        if m not in data:
            continue
        st = STYLE[m]
        ns = sorted(data[m])
        med = [sorted(data[m][n])[len(data[m][n]) // 2] for n in ns]
        lo = [min(data[m][n]) for n in ns]
        hi = [max(data[m][n]) for n in ns]
        ax.fill_between(ns, lo, hi, color=st["band"], alpha=0.35, linewidth=0)
        label = _ar(LABELS_AR[m]) if lang == "ar" else st["label"]
        ax.plot(ns, med, ls=st["ls"], marker=st["marker"], color=st["color"], markersize=3.5, lw=1.1, label=label)
    ax.set_xscale("log"); ax.set_yscale("log")
    from matplotlib.ticker import NullFormatter, ScalarFormatter
    ns_all = sorted({n for m in data for n in data[m]})
    ax.set_xticks(ns_all)
    ax.xaxis.set_major_formatter(ScalarFormatter())
    ax.xaxis.set_minor_formatter(NullFormatter())
    lab = {k: _ar(v) for k, v in LABELS_AR.items()} if lang == "ar" else LABELS_EN
    ax.set_xlabel(lab["x"]); ax.set_ylabel(lab["y"])
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.grid(True, which="major", ls=":", lw=0.5, color="0.6")
    ax.legend(frameon=False, loc="upper left", handlelength=2.6)
    fig.tight_layout()
    fig.savefig(out_path, dpi=300)
    plt.close(fig)
    return out_path
