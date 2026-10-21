# AES proof provenance

The linear decomposition used in [AESLinear.lean](AESLinear.lean) follows the
approach inspected in Gregory Morse's CryptoQUBO formalization:

- `formal/CryptoQUBO/AesMixColumnRows.lean`
- `formal/CryptoQUBO/AesMixColumnsReference.lean`
- `formal/CryptoQUBO/AesFixedMultipliers.lean`

The inspected local checkout was
`C:\Users\Gregory\Documents\GitHub\CryptoQUBO`, commit
`f24e13472bbf4e7f57631699ad748d4f4c8e7a7f`. Inspection and the license copy
were read-only operations on that checkout.

This repository adapts the proof strategy to `BitVec 8` and Lean's standard
library. It does not import the CryptoQUBO project or its Mathlib dependency.
Linearity distributes `xtime` through XOR, and associative/commutative
normalization cancels duplicate terms in the composed matrices. The remaining
AES definitions follow FIPS 197, with a kernel-checked encryption test vector.

The original MIT notice is retained in
[CryptoQUBO-MIT.txt](../LICENSES/CryptoQUBO-MIT.txt).


Set 3 implements MT19937 from Makoto Matsumoto and Takuji Nishimura's
[2002 algorithm specification](https://www.math.sci.hiroshima-u.ac.jp/m-mat/MT/MT2002/emt19937ar.html)
and [reference C source](https://www.math.sci.hiroshima-u.ac.jp/m-mat/MT/MT2002/CODES/mt19937ar.c).
The reviewed Python, C# and Lean implementations are written here; reference
C code was downloaded only to the ignored research output directory.
The numerical [reference vectors](../data/mt19937-reference.json) were generated
with NumPy's scalar-seeded legacy MT19937 and cross-checked with CPython's
generator after injecting the seeded state. They include provenance and the
NumPy version used. These checks do not assert MT's period or cryptographic
security. Its authors explicitly describe it as unsuitable for cryptographic
use without further construction.

Set 4's SHA-1, MD4 and HMAC implementations were written here from the
algorithm specifications in [RFC 3174](https://www.rfc-editor.org/info/rfc3174/),
[RFC 1320](https://www.rfc-editor.org/info/rfc1320/) and
[RFC 2104](https://www.rfc-editor.org/info/rfc2104/).
No reference implementation source was copied. Standard known-answer values
are checked against [RFC 2202](https://www.rfc-editor.org/info/rfc2202/).
The binary [hash reference vectors](../data/hash-reference.json) were generated
independently with CPython hashlib and OpenSSL's MD4 legacy provider; tool
versions and input bytes are recorded in that artifact. OpenSSL is not a
runtime dependency. The CryptoQUBO checkout was not modified.

Set 7's MD4 differential and message-modification analysis follows the published
descriptions in Xiaoyun Wang et al., *Cryptanalysis of the Hash Functions MD4
and RIPEMD* (EUROCRYPT 2005), and Yusuke Naito et al., *Improved Collision
Attack on MD4* (Cryptology ePrint 2005/151 and the longer IPSJ technical report).
The runtime modifier was migrated from this repository's preserved 2019 code;
no reference implementation source was copied from either paper. Paper vectors,
probability arithmetic and identified errata are documented in
[MD4_ERRATA.md](../docs/MD4_ERRATA.md).


The general Schoof/SEA geometry reuses 423 attributed TauCeti proof modules
from commit `71d0c01b9c4dbbe7b85d80cda75b30e1d44a8afb`, under Apache-2.0.
Original author/copyright notices and the [license](TauCeti/LICENSE) are
retained. [The source manifest](TauCeti/UPSTREAM.json) records exact hashes,
Lean/Mathlib revisions and verification scope; [the patch ledger](TauCeti/UPSTREAM_PATCHES.json)
records four marked compatibility adaptations. The Python/C# algorithms
are manual implementations. The new eta-series generators reimplement
this repository's legacy algorithms with explicit coefficient/precision
conventions; no MIRACL or other external implementation was copied.


The additional 42 unchanged modules cover ordinary/supersingular reduction,
endomorphism commutativity, normalized Velu quotient coordinates, isogenies,
descent and exhaustiveness. The Galois-descent module retains its original
attribution to the FLT project, including Kevin Buzzard, Michael Stoll and
Claude, as carried by the pinned TauCeti source. No upstream source in this
extension was changed. The eta generators remain this repository's manual runtime implementations;
their Lean
proofs reuse Mathlib's proved symmetric-polynomial and root-of-unity theory.
Newton's identity is attributed to the one-page combinatorial proof of
Doron Zeilberger (1984), as documented in the research register.
