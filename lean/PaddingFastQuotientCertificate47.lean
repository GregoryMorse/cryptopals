import PaddingFastQuotientWindow47
import PaddingFastQuotientSourceBudget47

set_option autoImplicit false

namespace Cryptopals.PaddingFastQuotientCertificate47

open PaddingFastQuotientWindow47
open PaddingFastQuotientDepth47 PaddingFastQuotientSourceBudget47
open PaddingFastQuotientSigned47 PaddingSourceSeek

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

/-- A short sequential scan returns the same first window as bisection when
    all preceding windows were checked empty. -/
theorem direct_prefix_hit_eq_first
    (lower upper modulus b first stop candidate : Nat)
    (positiveB : 0 < b)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b)
    (bounds : first ≤ candidate ∧ candidate < stop)
    (earlierEmpty : ∀ quotient, first ≤ quotient → quotient < candidate →
      quotientHigh lower modulus b quotient <
        quotientLow upper modulus b quotient)
    (hit : quotientLow upper modulus b candidate ≤
      quotientHigh lower modulus b candidate) :
    candidate = findFirstNonempty lower upper modulus b first stop := by
  have prefixZero :
      fastPairCountBetween lower upper modulus b first candidate = 0 := by
    by_contra nonzero
    have positive : 0 < fastPairCountBetween lower upper modulus b first candidate :=
      Nat.pos_of_ne_zero nonzero
    obtain ⟨quotient, lowerBound, upperBound, feasible⟩ :=
      (positive_count_iff_nonempty_window lower upper modulus b first candidate
        positiveB domain bounds.1).mp positive
    have empty := earlierEmpty quotient lowerBound upperBound
    omega
  exact certified_quotient_eq_first lower upper modulus b first stop candidate
    positiveB domain bounds prefixZero hit

/-- Eight direct empty-window checks certify the exact zero-count prefix
    consumed by the Euclidean bisection. -/
theorem eight_empty_implies_zero_prefix
    (lower upper modulus b first : Nat)
    (positiveB : 0 < b)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b)
    (eightEmpty : ∀ quotient, first ≤ quotient → quotient < first + 8 →
      quotientHigh lower modulus b quotient <
        quotientLow upper modulus b quotient) :
    fastPairCountBetween lower upper modulus b first (first + 8) = 0 := by
  by_contra nonzero
  have positive : 0 < fastPairCountBetween lower upper modulus b first
      (first + 8) := Nat.pos_of_ne_zero nonzero
  obtain ⟨quotient, lowerBound, upperBound, feasible⟩ :=
    (positive_count_iff_nonempty_window lower upper modulus b first
      (first + 8) positiveB domain (by omega)).mp positive
  have empty := eightEmpty quotient lowerBound upperBound
  omega

/-- If the short scan found no window, bisection from its right endpoint has
    exactly the same answer as bisection from the original start. -/
theorem empty_prefix_tail_eq_first
    (lower upper modulus b first stop : Nat)
    (positiveB : 0 < b)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b)
    (bounds : first + 8 ≤ stop)
    (prefixZero :
      fastPairCountBetween lower upper modulus b first (first + 8) = 0)
    (tailPositive :
      0 < fastPairCountBetween lower upper modulus b (first + 8) stop) :
    findFirstNonempty lower upper modulus b (first + 8) stop =
      findFirstNonempty lower upper modulus b first stop := by
  have tail := find_first_nonempty_spec lower upper modulus b (first + 8)
    stop positiveB domain bounds tailPositive
  have prefixSplit := fast_pair_count_split lower upper modulus b first
    (first + 8)
    (findFirstNonempty lower upper modulus b (first + 8) stop)
    positiveB domain (by omega) tail.1
  have prefixEmpty :
      fastPairCountBetween lower upper modulus b first
        (findFirstNonempty lower upper modulus b (first + 8) stop) = 0 := by
    rw [prefixSplit, prefixZero, tail.2.2.2]
  exact certified_quotient_eq_first lower upper modulus b first stop
    (findFirstNonempty lower upper modulus b (first + 8) stop)
    positiveB domain ⟨by omega, tail.2.1⟩ prefixEmpty tail.2.2.1

/-- Source-shaped direct scan of a fixed number of adjacent windows. -/
def scanNonempty (lower upper modulus b : Nat) : Nat → Nat → Option Nat
  | _, 0 => none
  | first, count + 1 =>
      if quotientLow upper modulus b first ≤ quotientHigh lower modulus b first then
        some first
      else
        scanNonempty lower upper modulus b (first + 1) count

theorem scan_some_first
    (lower upper modulus b count : Nat) :
    ∀ first candidate,
      scanNonempty lower upper modulus b first count = some candidate →
      first ≤ candidate ∧ candidate < first + count ∧
      quotientLow upper modulus b candidate ≤
        quotientHigh lower modulus b candidate ∧
      ∀ quotient, first ≤ quotient → quotient < candidate →
        quotientHigh lower modulus b quotient <
          quotientLow upper modulus b quotient := by
  induction count with
  | zero =>
      intro first candidate result
      simp [scanNonempty] at result
  | succ count ih =>
      intro first candidate result
      by_cases hit : quotientLow upper modulus b first ≤
          quotientHigh lower modulus b first
      · simp [scanNonempty, hit] at result
        subst candidate
        exact ⟨by omega, by omega, hit, by omega⟩
      · have tail : scanNonempty lower upper modulus b (first + 1) count =
            some candidate := by simpa [scanNonempty, hit] using result
        obtain ⟨lowerBound, upperBound, feasible, earlier⟩ :=
          ih (first + 1) candidate tail
        refine ⟨by omega, by omega, feasible, ?_⟩
        intro quotient lowerQuotient upperQuotient
        by_cases same : quotient = first
        · subst quotient
          omega
        · exact earlier quotient (by omega) upperQuotient

theorem scan_none_all_empty
    (lower upper modulus b count : Nat) :
    ∀ first,
      scanNonempty lower upper modulus b first count = none →
      ∀ quotient, first ≤ quotient → quotient < first + count →
        quotientHigh lower modulus b quotient <
          quotientLow upper modulus b quotient := by
  induction count with
  | zero =>
      intro first _ quotient _ upperBound
      omega
  | succ count ih =>
      intro first result quotient lowerBound upperBound
      by_cases hit : quotientLow upper modulus b first ≤
          quotientHigh lower modulus b first
      · simp [scanNonempty, hit] at result
      · have tail : scanNonempty lower upper modulus b (first + 1) count =
            none := by simpa [scanNonempty, hit] using result
        by_cases same : quotient = first
        · subst quotient
          omega
        · exact ih (first + 1) tail quotient (by omega) (by omega)

/-- The complete eight-window hybrid selector, using the checked Euclidean
    bisection as its tail, returns the same first window as full bisection. -/
def hybridFirst (lower upper modulus b first stop : Nat) : Nat :=
  match scanNonempty lower upper modulus b first 8 with
  | some quotient => quotient
  | none => findFirstNonempty lower upper modulus b (first + 8) stop

theorem hybrid_first_eq_fast
    (lower upper modulus b first stop : Nat)
    (positiveB : 0 < b)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b)
    (bounds : first + 8 ≤ stop)
    (positive : 0 < fastPairCountBetween lower upper modulus b first stop) :
    hybridFirst lower upper modulus b first stop =
      findFirstNonempty lower upper modulus b first stop := by
  unfold hybridFirst
  cases choice : scanNonempty lower upper modulus b first 8 with
  | some candidate =>
      obtain ⟨lowerBound, upperBound, feasible, earlier⟩ :=
        scan_some_first lower upper modulus b 8 first candidate choice
      exact direct_prefix_hit_eq_first lower upper modulus b first stop candidate
        positiveB domain ⟨lowerBound, by omega⟩ earlier feasible
  | none =>
      have allEmpty :=
        scan_none_all_empty lower upper modulus b 8 first choice
      have prefixZero := eight_empty_implies_zero_prefix lower upper modulus b
        first positiveB domain allEmpty
      have split := fast_pair_count_split lower upper modulus b first
        (first + 8) stop positiveB domain (by omega) bounds
      have tailPositive :
          0 < fastPairCountBetween lower upper modulus b (first + 8) stop := by
        omega
      exact empty_prefix_tail_eq_first lower upper modulus b first stop
        positiveB domain bounds prefixZero tailPositive

/-- On every admitted source interval with a real byte width, the entire
    eight-window hybrid returns the exact quotient selected by source `seek`.
    This is an algorithmic equality, not a bound on the number of oracle calls. -/
theorem hybrid_eq_source_seek
    (lower upper modulus b first : Nat)
    (largeB : 3 ≤ b) (positiveModulus : 0 < modulus)
    (domain : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    (seek ((lower : Int), (upper : Int)) (modulus : Int)
      (b : Int) (first : Int) (3 * (b : Int)).toNat).answer =
      some ((hybridFirst lower upper modulus b first
        (first + 3 * b) : Nat) : Int) := by
  have positiveB : 0 < b := by omega
  have positive := three_b_range_has_positive_count lower upper modulus b first
    positiveB positiveModulus domain
  have same := hybrid_first_eq_fast lower upper modulus b first
    (first + 3 * b) positiveB domain (by omega) positive
  rw [same]
  exact fast_first_eq_three_b_seek lower upper modulus b first
    positiveB positiveModulus domain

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
