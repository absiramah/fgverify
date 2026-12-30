# Experiment protocol (E1, E2, production policy)

> Status for the paper (release v1.1.1; code and data as in v1.1.0): E1 ran on an FG-30G with FortiOS 7.6.7 build 3704 and, for P1 only, on a FortiGate-VM with FortiOS 7.4.14 build 2949. The paper's E1 uses the policy-lookup REST call only; **no live traffic was sent**. Section 2 below is an optional procedure that was not run for the paper.

Each step names the command, its outputs, and what to keep as evidence.
Keep every output folder unchanged after a run. Its `manifest.json` holds the SHA-256 of each file.

## 0. Before any measurement

1. `pip install -e ".[test,arabic]"` and run `pytest`. All tests must pass. Keep the console output.
2. Run `fgverify enumcheck --policies 500`. Both exact detectors must reach a rate of 1.0. A single mismatch stops the protocol: report it, fix it, and rerun.
3. Fix the parameters in writing before running:
   * box limit 100,000;
   * E2 sizes 50 to 5,000;
   * seeds 42–71 (30 seeds);
   * E1 acceptance criterion: 100 % agreement (decision and policy ID) on exactly modelled flows; every disagreement is explained;
   * at least 10,000 probes per platform.

## 1. E1 on each platform (FG-30G with FortiOS 7.6.7; FortiGate-VM with FortiOS 7.4.14)

1. **Lab only.**
   * Back up the unit's configuration (`execute backup config ...`).
   * Record `get system status`: model, version, build.
2. **Test policy.** `fgverify e1-testpolicy --interfaces <WAN> <LAN> <DMZ> --gateway <WAN next hop> --set-interface-ips --out e1_test_policy.conf`.
   * Address plan: LAN 10.10.0.0/16, DMZ 172.20.0.0/16, external objects behind the WAN default route. Every rule's destination is routed out of the rule's own outgoing interface, so every rule can be reached; a rule routed elsewhere could never match on the device and would go untested.
   * `--set-interface-ips` sets LAN/DMZ addresses (10.10.0.1/16, 172.20.0.1/16). Leave it out if those ports carry management traffic, and set the addresses yourself.
   * Paste the file into the CLI.
3. **Export.** `show full-configuration` → `device_full_config.conf`.
   * The model always reads the export from the device, never the file you pasted.
4. **Probes.** `fgverify e1-probes device_full_config.conf --n 10000 --out probes_<platform>.csv`.
   * Keep the file. Its seed (default 7) is recorded in the manifest.
   * Check: every exact rule that the detector does not report as covered decides some probes (`model_policy` column); covered rules decide none.
5. **API access.**
   * Create a REST API administrator with a read-only profile and trusted hosts limited to your workstation.
   * Put the token in an environment variable (`FGT_TOKEN`). Never write it on the command line or in a file.
6. **Pilot.** `fgverify e1-lookup ... --pilot` sends 100 probes.
   * Open `answers.jsonl` and check that every line has a non-empty `policy_id`.
   * If not, read the `raw` answer and extend `extract_policy_id` in `e1/lookup.py`.
7. **Full run.** Run the same command without `--pilot`.
   * It resumes after an interruption.
   * Keep `answers.jsonl` unchanged: it holds the device's raw answers.
   * CLI alternative: `fgverify e1-cli --probes probes.csv --out cmds.txt`, run the commands in an SSH session with logging, then `fgverify e1-cli --probes probes.csv --session-log session.log --out answers.jsonl --platform <name>`.
8. **Compare.** `fgverify e1-compare device_full_config.conf --probes ... --answers ... --platform <name> --out-prefix results/e1`.
   * Outputs: `*_summary.json`, `*_disagreements.csv` (with an empty `cause` column) and `*_manifest.json`.
9. **Disagreements.**
   * Replay each one by hand on the CLI (`diagnose firewall iprope lookup ...`).
   * Write the cause in the `cause` column. Keep the screenshots.
10. **Table III.** `fgverify e1-table FG-30G=results/e1_FG-30G_summary.json VM=results/e1_VM_summary.json`.

## 2. Live traffic (optional; not run for the paper)

1. Enable logging on every policy (`set logtraffic all`) and on the implicit deny (`config log setting` / `set fwpolicy-implicit-log enable`).
2. Two test hosts, one on LAN and one on DMZ (for example 10.10.0.5 and 172.20.1.9). Note each host's address. Flows that would stay on the host's own segment are never generated, since they never cross the firewall.
3. `fgverify live-sample device_full_config.conf --hosts <if>=<ip> <if>=<ip> --n 300 --out live.csv`.
4. On each host: `fgverify live-send --flows live.csv --src-ip <its ip>`.
5. Wait for sessions to close, then export the forward-traffic log as text → `traffic_log.txt`.
6. `fgverify live-compare --flows live.csv --log traffic_log.txt --out results/live_summary.json`.

## 3. E2

1. `fgverify e2-run --out e2_results`.
   * It runs every size × seed × detector in separate processes and writes `e2_runs.csv`, `e2_cross.jsonl`, the policies, their reference labels, the labels from each detector, and `manifest.json`.
   * The full grid takes hours because of the atomic-predicate baseline. Run it on an otherwise idle machine and record the hardware.
2. `fgverify e2-summary e2_results` for per-size times, memory, and paired statistics.
3. `fgverify e2-table e2_results` for Table IV and the cross-detector agreement.
4. `fgverify e2-figure e2_results --out fig2_runtime.pdf` for a runtime chart (not in the paper; Tables V and VI give the numbers). Add `--lang ar` for Arabic axis labels.

## 4. Production policy

1. Get written permission from the owner.
2. `export FGV_KEY=<random secret>` and `fgverify anonymise prod.conf --out prod_anon.conf`. Only the anonymised file leaves the owner's site.
3. `fgverify production prod_anon.conf --out results/production`.
   * It reports the collectively covered rules, those confirmed by atomic predicates, and those missed by the pairwise baseline.

## 5. From outputs to the paper

| Paper item | Source |
|---|---|
| Table III, E1 text (Section VI-A), abstract (E1) | `results/e1_<platform>_summary.json`, `e1-table` |
| Table IV, collective counts, agreement (Section VI-B) | `e2-table` |
| Tables V and VI, times, memory (Section VI-C) | `e2-summary`; `e2-figure` draws a chart that is not in the paper |
| Organizational and production counts (Section VI-E) | `results/production/production_summary.json` |
| Environment section | `manifest.json` files |
