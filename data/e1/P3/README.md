# P3: the seven disagreements

`e1_P3_disagreements.csv` lists the 7 of 8,760 exact-flow probes where the model
and the FG-30G differ (6 decisions, 7 rule IDs). The paper (Section VI-A) keeps
them as disagreements, so the preset criterion is **not met** on P3.

* **Probes 739, 740, 750, 751, 759, 760.** Destination `192.168.2.0` or
  `192.168.2.255` through `wan`. The model gives rule 15 (accept); the device
  gives policy 0 (deny).
* **Probe 3442.** Destination `192.168.2.0`. Both deny, but the model gives
  rule 1 and the device gives policy 0, so only the rule ID differs.

**Cause.** The `wan` interface gets its address by DHCP. The export records it
only as `set mode dhcp`, without the leased address and mask. On the device,
`192.168.2.0` and `192.168.2.255` were the network and broadcast addresses of
that leased subnet. Such addresses are out of scope (paper Table II), but the
export does not show the subnet, so the parser could not exclude them. These
seven flows were therefore wrongly treated as exactly modeled. An intervention on
the device confirmed the cause (Section VI-A).

This is a limit of what a configuration export records, not a change to the
data: the files here are the raw answers as logged.
