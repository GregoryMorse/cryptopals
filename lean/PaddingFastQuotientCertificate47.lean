import PaddingFastQuotientWindow47
import PaddingFastQuotientSourceBudget47

set_option autoImplicit false

namespace Cryptopals.PaddingFastQuotientCertificate47

open PaddingFastQuotientWindow47
open PaddingFastQuotientDepth47 PaddingFastQuotientSourceBudget47

/-- A compact certificate for the first feasible quotient: no integer pair
    occurs before it, and its own window contains one. This can validate a
    selector implemented with a short direct scan followed by bisection. -/
theorem certified_quotient_eq_first
    (lower upper modulus b first stop candidate : Nat)
    (positiveB : 0 < b)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b)
    (bounds : first ≤ candidate ∧ candidate < stop)
    (prefixZero : fastPairCountBetween lower upper modulus b first candidate = 0)
    (hit : quotientLow upper modulus b candidate ≤
      quotientHigh lower modulus b candidate) :
    candidate = findFirstNonempty lower upper modulus b first stop := by
  have ordered : first ≤ stop := by omega
  have positive : 0 < fastPairCountBetween lower upper modulus b first stop :=
    (positive_count_iff_nonempty_window lower upper modulus b first stop
      positiveB domain ordered).mpr ⟨candidate, bounds.1, bounds.2, hit⟩
  let selected := findFirstNonempty lower upper modulus b first stop
  have found := find_first_nonempty_spec lower upper modulus b first stop
    positiveB domain ordered positive
  have selectedLe : selected ≤ candidate := by
    by_contra less
    have empty := find_first_nonempty_minimal lower upper modulus b first stop
      positiveB domain ordered positive candidate bounds.1 (by omega)
    omega
  have candidateLe : candidate ≤ selected := by
    by_contra less
    have counted : 0 < fastPairCountBetween lower upper modulus b
        first candidate :=
      (positive_count_iff_nonempty_window lower upper modulus b first candidate
        positiveB domain bounds.1).mpr
          ⟨selected, found.1, by omega, found.2.2.1⟩
    omega
  omega

/-- On the exact byte-power four-candidate family, Euclidean range-count
    bisection uses only a bit-length-sized number of counts per search. This
    bounds arithmetic count calls, not the oracle calls of a full attack. -/
theorem byte_power_gap_fast_range_counts (index : Nat) :
    let b := 256 ^ (index + 2)
    let lower := 3 * b - 4
    let upper := 3 * b - 1
    let modulus := 255 * lower - 1
    (findFirstWithCalls lower upper modulus b 4 (4 + 3 * b)).2 ≤
      (3 * b).size + 1 := by
  have positivePower : 0 < (256 : Nat) ^ (index + 1) :=
    Nat.pow_pos (by decide : 0 < (256 : Nat))
  have largeB : 4 ≤ (256 : Nat) ^ (index + 2) := by
    rw [show index + 2 = index + 1 + 1 by omega, pow_succ]
    omega
  dsimp only
  have domain :
      2 * 256 ^ (index + 2) ≤ 3 * 256 ^ (index + 2) - 4 ∧
      3 * 256 ^ (index + 2) - 4 ≤ 3 * 256 ^ (index + 2) - 1 ∧
      3 * 256 ^ (index + 2) - 1 < 3 * 256 ^ (index + 2) := by
    omega
  exact (source_seek_logarithmic_count_calls
    (3 * 256 ^ (index + 2) - 4) (3 * 256 ^ (index + 2) - 1)
    (255 * (3 * 256 ^ (index + 2) - 4) - 1)
    (256 ^ (index + 2)) 4 (by omega) (by omega) domain).2

end Cryptopals.PaddingFastQuotientCertificate47
