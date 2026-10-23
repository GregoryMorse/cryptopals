# Challenge 56: completed operational calibration and recovery

This immutable cache contains the completed 53,687,091,200-key operational
calibration and its linked 16,271,766,400-query cookie-recovery experiment.
The attack has sixteen alignments of 1,016,985,400 encryptions. Its thirty
integer-score margin certificates pass, recovering the public challenge
cookie. The sample keys themselves are not stored.

Run `python scripts/cache_rc4_qualified.py` to check the manifest hashes,
both calibration rows, every candidate and margin, and the result's binding
to the calibration receipt. Run `python scripts/check_rc4_host_routes.py`
to replay the completed checkpoint through the current Python and C#
runners and check manual/reference scorer parity. Neither command samples
new keys. The replay also checks a synthetic uniform-histogram rejection
case; that control is not evidence about RC4's output distribution.

The recovery guarantee is conditional: under the explicitly named
`RC4ScoreMomentTotal.H_RC4` population-moment hypothesis and the stated
independent uniform-key sampling model, calibration rejection, wrong output
or a missing margin have total probability at most `3*2^-130 < 2^-128`.
The cached successful run is regression evidence, not proof of that
hypothesis or of the entropy source. The separate predeclared `2^39`-key
empirical test remains in [its own cache](../rc4_empirical_2p39/README.md).

The four numeric checkpoint/result files were copied byte-for-byte from
the independently audited completed experiment. `manifest.json` records
their identities and the exact conditional claim. The installer refuses to
replace this experiment with a different sample.
