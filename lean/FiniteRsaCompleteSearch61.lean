import FiniteRsaExponentSearch61
import Mathlib.Data.List.ProdSigma

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.FiniteRsaCompleteSearch61

open ConcreteFiniteSelection61 FiniteRsaExponentSearch61

/-- A Boolean presentation of the bounded mathematical admission predicate. -/
def admissionFlag (pair : Pair128) : Bool :=
  @decide (BoundedAdmitted pair) (boundedAdmittedDecision pair)

theorem admission_flag_spec (pair : Pair128) :
    admissionFlag pair = true ↔ BoundedAdmitted pair := by
  simp only [admissionFlag, decide_eq_true_eq]

/-- A computable enumeration of every ordered pair in the width-bounded domain. -/
def pairScan : List Pair128 :=
  List.finRange (2 ^ 128) ×ˢ List.finRange (2 ^ 128)

/-- Exhaustive deterministic selection over the full ordered pair domain.
The enumeration is intentionally independent of any certified witness. -/
def firstBoundedPair : Option Pair128 :=
  pairScan.find? admissionFlag

theorem pair_scan_population :
    pairScan.length = 2 ^ 256 := by
  simp only [pairScan, List.length_product, List.length_finRange]
  rw [← pow_add]

theorem pair_scan_contains (pair : Pair128) : pair ∈ pairScan := by
  rcases pair with ⟨left, right⟩
  exact List.mem_product.mpr
    ⟨List.mem_finRange left, List.mem_finRange right⟩

theorem first_bounded_pair_isSome : firstBoundedPair.isSome = true := by
  apply List.find?_isSome.mpr
  refine ⟨certifiedPair, pair_scan_contains certifiedPair, ?_⟩
  · exact (admission_flag_spec certifiedPair).mpr
      ((admitted_iff_bounded certifiedPair).mp certified_pair_admitted)

theorem first_bounded_pair_sound (pair : Pair128)
    (result : firstBoundedPair = some pair) : Admitted pair := by
  have flag : admissionFlag pair = true := by
    exact List.find?_some (by simpa only [firstBoundedPair] using result)
  exact (admitted_iff_bounded pair).mpr ((admission_flag_spec pair).mp flag)

theorem first_bounded_pair_total :
    ∃ pair : Pair128, firstBoundedPair = some pair ∧ Admitted pair := by
  obtain ⟨pair, found⟩ := Option.isSome_iff_exists.mp first_bounded_pair_isSome
  exact ⟨pair, found, first_bounded_pair_sound pair found⟩

end Cryptopals.FiniteRsaCompleteSearch61
