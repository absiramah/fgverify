# fgverify

A verified, evidence-driven model of FortiGate (FortiOS) IPv4 firewall policies:
formal model, exact anomaly classification, synthetic policy generation with known
labels, and the tooling for the two experiments of the paper:

* **E1**: validating the model against a FortiGate 30G and a FortiGate-VM by the policy-lookup REST call (an optional live-traffic check exists but was not used in the paper).
* **E2**: comparing exact detection by effective regions with pairwise detection and with an atomic-predicate baseline.

Raw experiment data for every number in the paper (sanitized): [`data/README.md`](data/README.md).

Arabic guide: [`docs/GUIDE_AR.md`](docs/GUIDE_AR.md). Step-by-step experiment protocol: [`docs/PROTOCOL.md`](docs/PROTOCOL.md).

---

## 1. What it does

| Paper section | Module | What it implements |
|---|---|---|
| III-A Flows and match sets | `fgverify/model.py`, `fortios/objects.py` | Flow space `I×I×A×A×V`; objects resolved to integer intervals; rule match set `B_k` as disjoint 5-D boxes |
| III-B Behavior | `model.Policy.decide` | First match in list order (not ID order), implicit deny, disabled rules skipped |
| III-C, III-D Exact and opaque features, bounds | `fortios/objects.py` | Opaque rules get inner/outer sets `B_k⁻ ⊆ B_k⁺`; never removed or merged; Table II |
| IV-A, IV-B Effective regions, computation | `detect/effective.py` | `E_k = B_k \ (B_1 ∪ … ∪ B_{k-1})`, anomaly types, box limit L = 100,000 → *unresolved* (Algorithm 1) |
| IV-C Formal correctness (Theorem 1) | `detect/effective.py` | Candidate/guaranteed/uncertain regions; *undecided* labels |
| IV-D Collective coverage | `detect/effective.py` | Rules covered by several earlier rules together |
| IV-E Baselines | `detect/pairwise.py`, `detect/atomic.py` | Pairwise baseline; atomic-predicate baseline (same labels, different cost) |
| V-A E1 | `e1/` | Test policies P1–P3, probe flows, REST/CLI lookup, comparison |
| V-B E2 | `generator.py`, `e2/runner.py` | Generated policies as FortiOS configuration text with reference labels; sizes × seeds × detectors in isolated processes; time, memory, P/R |
| V-C Model checks | `detect/enumerate.py`, `experiments/` | Brute-force and interpretation oracles, feature suite, ablation |
| VI-E Organizational policies | `anonymise.py`, `production` command | Prefix-preserving anonymisation; detection on owner-held policies (not published) |
| Environment | `manifest.py` | Versions, parameters, SHA-256 of inputs and outputs |
| VI Results | `stats.py`, `e1-table`, `e2-table`, `report/figures.py` | Clopper–Pearson intervals (Table III), paired bootstrap; Tables III–VI. The runtime chart of `report/figures.py` is not in the paper |

### Anomaly classes (per rule)

| Label | Definition (paper, Section IV-A) |
|---|---|
| `shadowing` | `E_k = ∅` and some flow of `B_k` already gets the other action |
| `upward_redundancy` | `E_k = ∅` and every flow of `B_k` already gets `a_k` |
| `downward_redundancy` | `E_k ≠ ∅`, but removing `r_k` changes no decision (later rules or the implicit deny give `a_k`) |
| `generalisation` | an earlier rule `r_j` with `B_j ⊊ B_k` and the other action |
| `correlation` | an earlier rule overlapping `B_k`, neither containing the other, other action |

Further fields: `collective` (covered, but by no single earlier rule), `type_undecided` /
`downward_undecided` (an opaque rule makes the answer unknowable from the configuration),
`status = unresolved` (box limit reached; nothing is claimed), `opaque_unreachable`.

## 2. Installation

**Windows:** install Python ≥ 3.10 (tick *Add python.exe to PATH*), double-click `install.bat` once, then `start_gui.bat` for the graphical interface (or `run.bat` for a text menu).

**Any system:** Python ≥ 3.10.

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[test,arabic]"
pytest                                                  # 37 tests, about 10 s
```

## 3. Graphical interface

`fgverify gui` (or `start_gui.bat`) serves a local web interface at http://127.0.0.1:8765/ and opens it in the browser. It is in Arabic, right to left.

**Pages:**
* **Home:** overview with quick actions.
* **Data:** import a `.conf` (optionally anonymised), generate random policies, manage datasets.
* **Policies:** the rules as the model sees them.
* **Anomalies:** run the three detectors; counts, chart, timing, P/R against reference labels, per-rule labels, CSV export.
* **Evidence & flow trace:** readable match set, effective region, witness flows, related rules, packet trace.
* **E1:** test policy, probes, REST/CLI lookup, comparison, E1 table (paper Table III), optional live traffic.
* **E2:** enumeration check, runs, time/memory charts, cost tables (paper Tables IV–VI).
* **Report:** checklist plus a downloadable HTML report.
* **Jobs:** background tasks with live logs and cancel.
* **Settings:** analysis limits and environment.

**How it runs:**
* Data live in `workspace/`.
* Long tasks run as separate processes.

**Security:**
* The server binds to 127.0.0.1 only.
* It checks the Host header.
* It requires a custom header on state-changing requests, so other web pages cannot drive it.
* It serves a strict Content-Security-Policy.
* It never stores the API token or the anonymisation key.

**Dependencies:** the Python standard library on the server side, and no external JavaScript libraries.

## 3b. Quick start (command line)

```bash
# what the model sees in a configuration (use 'show full-configuration' or a backup file)
fgverify parse examples/sample_fortios.conf

# classify every rule with all three detectors
fgverify detect examples/sample_fortios.conf --method all --out labels.csv

# a synthetic policy with reference labels
fgverify generate --rules 500 --seed 42 --out generated/

# both exact detectors against exhaustive enumeration (must be 100 %)
fgverify enumcheck --policies 500
```

## 4. Experiments

See [`docs/PROTOCOL.md`](docs/PROTOCOL.md) for the full procedure. Short form:

```bash
# E1 (per platform: FG-30G, then FortiGate-VM)
fgverify e1-testpolicy --interfaces wan internal1 internal2 --gateway 192.0.2.254 --set-interface-ips --out e1_test_policy.conf   # WAN LAN DMZ; load on the lab unit
fgverify e1-probes device_full_config.conf --n 10000 --out probes_30g.csv
export FGT_TOKEN=...                                                                    # read-only API admin
fgverify e1-lookup --probes probes_30g.csv --host 192.0.2.1 --platform FG-30G --out answers.jsonl --pilot
fgverify e1-lookup --probes probes_30g.csv --host 192.0.2.1 --platform FG-30G --out answers.jsonl
fgverify e1-compare device_full_config.conf --probes probes_30g.csv --answers answers.jsonl --platform FG-30G --out-prefix results/e1
fgverify e1-table FG-30G=results/e1_FG-30G_summary.json VM=results/e1_VM_summary.json

# live traffic (FG-30G)
fgverify live-sample device_full_config.conf --hosts internal1=10.10.0.5 wan=192.0.2.50 --n 300 --out live.csv
fgverify live-send --flows live.csv --src-ip 10.10.0.5        # on each test host
fgverify live-compare --flows live.csv --log traffic_log.txt

# E2
fgverify enumcheck --policies 500
fgverify e2-run --out e2_results            # sizes 50…5000, seeds 42–71 (30 seeds), three detectors,
                                            # each run repeated 5 times (median time, max memory; --repeats)
fgverify e2-table e2_results
fgverify e2-figure e2_results --out fig2_runtime.pdf

# production policy
export FGV_KEY=...                           # anonymisation key, kept outside the repository
fgverify anonymise prod.conf --out prod_anon.conf
fgverify production prod_anon.conf --out results/production
```

## 5. Why the results can be trusted

1. **Independent oracles.** Exhaustive enumeration (`detect/enumerate.py`) labels rules straight from the definitions, point by point. The synthetic reference labels come from the same oracle on coordinate-compressed cells, never from a detector under test.
2. **Two exact detectors.** Effective regions and atomic predicates are different algorithms. They must agree, and the tests and every E2 run check that they do.
3. **Property tests** (`tests/`):
   * both exact detectors equal enumeration on 450 random policies;
   * Proposition 1: with opaque rules, nothing claimed is false on the "true" policy (600 cases);
   * Proposition 2: pairwise coverage implies exact coverage, and the reverse fails;
   * anonymisation leaves every label unchanged;
   * E1: every exact rule that is not covered decides some probe, and every live flow crosses the firewall;
   * the box algebra preserves volumes and points.
4. **No guessing.** A rule over the box limit is *unresolved*. Answers that depend on opaque features are *undecided*. Answers the device did not return are counted as *missing*, never as agreement.
5. **Provenance.** Every run writes a manifest: versions, parameters, and SHA-256 of all files. E1 keeps the device's raw answers.

## 6. Scope and limits

The scope and limits are the paper's.
* **In scope:** IPv4 only; one VDOM at a time; policies in list order.
* **Modelled as opaque:** schedules, identity, Internet-service database (ISDB), FQDN/geography/dynamic addresses, VIPs, negation, source-port services.
* **VIP destinations:** FortiOS gives policies with a VIP, and deny policies with `match-vip`, priority for traffic to a VIP, after destination NAT. Flows addressed to a VIP's external address are therefore left undecided: they are removed from every rule's inner set (reason `vip-destination`), so no reported anomaly depends on them.
* **Lookup failures:** a policy-lookup answer that fails (`success: false`, HTTP or network error, or no policy field) is counted as missing, never as the implicit deny.
* **Not modelled:** Central NAT, consolidated mode, local-in policies, IPv6.
* **REST field names:** the policy-lookup answer format can change between FortiOS releases. Always run `--pilot` first and check that `policy_id` is filled.
* **Pairwise baseline:** it follows the classical pairwise definitions, which do not consider the implicit deny. A deny rule made redundant only by the implicit deny is therefore found by the exact detectors but not by the baseline.

## 7. Layout

```
fgverify/
  boxes.py            intervals, 5-D boxes, subtraction, numpy overlap index
  model.py            flow space, Rule, Policy, first-match semantics, routing
  fortios/            CLI configuration parser and object resolution
  detect/             effective, pairwise, atomic, enumerate (+ compression oracle)
  generator.py        synthetic policies + reference labels
  e1/                 test policy, probes, lookup (REST/CLI), compare, live traffic
  e2/runner.py        E2 grid, metrics, enumeration check, summaries
  stats.py            Clopper–Pearson, exact Wilcoxon, bootstrap
  anonymise.py        prefix-preserving anonymisation
  manifest.py         provenance
  report/figures.py   runtime chart (not in the paper)
  gui/                local web interface (server, background worker, static pages)
tests/                pytest suite
examples/             sample configuration, E1 test policy
docs/                 Arabic guide, experiment protocol
```
