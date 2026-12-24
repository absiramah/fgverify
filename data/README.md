# Experiment data

These files back the numbers in the paper *A Formal Model of FortiGate IPv4 Policies
Tested Against a Physical Device, and Exact Detection of Collective Rule Coverage*.

## What was changed before publishing

* **Secrets were removed** from every configuration export. That means passwords,
  keys, PSKs, certificates, tokens and `ENC` values, about 725 to 815 lines per file.
  Policies, objects, interfaces and routes are kept as exported.
* **Design labels were renamed** in the test-policy files and answer logs
  (for example a custom service category). Rules and values were not changed.
  The SHA-256 values in the `*_manifest.json` files refer to the original,
  unsanitized exports.
* **Not included:** the production policy and the three rewritten organizational
  policies (Section VI-E). They belong to their owners. The paper reports only counts
  for them.

## Map to the paper

| Paper | Folder | Contents |
|---|---|---|
| E1, P1–P3 (Table III) | `e1/P1`, `e1/P2`, `e1/P3` | sanitized export, probes, raw lookup answers, summary, disagreements |
| E1, fresh-seed rerun on P2 | `e1/P2_fresh_seed` | probes (seed 20261217), 9,986 answers, summary |
| E1, compiled policy table (P1) | `e1/P1_compiled_table` | per-rule comparison of parser match sets with `diagnose firewall iprope list` |
| E1, second release (FortiOS 7.4.14, FortiGate-VM on Azure) | `e1/P1_FortiOS_7.4.14_Azure` | CLI script that loads P1, sanitized export, 9,700 probes, answers, summary |
| Section VI-D, Batfish on P1–P3 | `batfish/` | `make_min.py` (reduces an export to the policy blocks Batfish reads), `run_batfish.py`, Batfish answers, rule-by-rule comparison |
| Section VI-D, Batfish on generated policies | `batfish/systematic` | 20 generated configs, run script that times both tools, results, comparison table |
| Section VI-D, small collective-coverage example | `batfish/C1` | 11-rule policy, Batfish answers, fgverify labels |
| E2, ablation, feature suite, scaling | `../experiments` | scripts and result files |
| E2 accuracy and cost (Tables IV, V) | `e2` | `e2_runs.csv` (210 policies × 3 detectors; each time is the median of five fresh-process runs, Table V takes the median over seeds), `e2_memory.csv` (seeds 42–51), `e2_downward_summary.json` |
| Interpretation oracle (Section VI-B) | — | `fgverify interpcheck --policies 2000 --seed 11 --exhaustive` and `fgverify interpcheck --policies 5000 --seed 11`; 2,212,846 interpretations in all, no violation |

Batfish 2026.08.27.3685 and pybatfish 2026.09.17.3748 were used, with
Python 3.10.5 on Windows. The FortiGate 30G ran FortiOS 7.6.7, and the FortiGate-VM
ran FortiOS 7.4.14 build 2949.
