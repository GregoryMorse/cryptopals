# Challenge 56 empirical receipt

The independent, predeclared `2^39`-key sample completed on 2026-10-18:
`549,755,813,888` fresh-key draws, with all empirical and total-profile
guards passing. The immutable checkpoint and result are stored here. Their
SHA-256 digests are respectively
`876cdae6abc072d81d6b0a4fabdf7d0ae4cc075332559e44d414561f22164ce3`
and `c9cebad9e5275abf41077051150b4b26de8d17e49c0c0e2a05bdfbc0cc89c6c5`.
`python scripts/cache_rc4_empirical.py` independently rechecks the receipt;
`scripts/check.py` requires it. Python/C# attack runners use the cached
receipt by default for full-budget runs, without repeating the sample.

The sample and its Lean false-certification theorem bound the chance of
accepting a bad population law under independent uniform key sampling. They
do not prove the exact RC4 law or bound the chance that the gate rejects it.
This is a 2^39-draw sample, not an exhaustive enumeration of the 2^128
possible 16-byte keys. Its cached histogram is sufficient to rerun the
receipt check without resampling; it is not a deductive keyspace certificate.

The collector was moved from a Windows checkpoint with 36,102,000,003 draws
to a Linux server on 2026-10-17. The SHA-256 transfer check matched, and a
one-draw resume proved format compatibility. On that server,
`python3 scripts/rc4_remote_worker.py status` reports its checkpoint and PID;
`stop` preserves the last completed million-draw checkpoint. A finished
result was fetched back and rechecked locally before installation here.
The collector was subsequently switched at 37,154,000,004 draws to a
bulk-entropy, allocation-light RC4 implementation. Its 32-byte keystream
specialization self-checks against the ordinary encryption route on 260 fixed
keys at every start. An isolated ten-million-key remote benchmark improved
from 5.06 seconds to 1.26 seconds with 32 workers. The sample's key law and
fixed guard protocol are unchanged; the software equivalence is checked by
those vectors, not formally proved from C# source.
