import PaddingFastWindowCount47
import PaddingWindowRefine47

set_option autoImplicit false

namespace Cryptopals.PaddingSignedFastCount47

open PaddingIntervals PaddingOracleHistory PaddingWindowRefine47
open PaddingFloorWindowCount47 PaddingFastWindowCount47

/-- Natural modular multiplication agrees exactly with the signed integer
formula on canonical nonnegative inputs. -/
theorem residue_cast (candidate multiplier modulus : Nat) :
    ((candidate : Int) * (multiplier : Int)) % (modulus : Int) =
      ((candidate * multiplier) % modulus : Nat) := by
  simpa only [Nat.cast_mul] using
    (Int.natCast_mod (candidate * multiplier) modulus).symm

theorem signed_window_iff (candidate multiplier modulus lower upper : Nat) :
    ((lower : Int) ≤
      ((candidate : Int) * (multiplier : Int)) % (modulus : Int) ∧
        ((candidate : Int) * (multiplier : Int)) % (modulus : Int) ≤
          (upper : Int)) ↔
      lower ≤ (candidate * multiplier) % modulus ∧
        (candidate * multiplier) % modulus ≤ upper := by
  simp only [residue_cast, Int.ofNat_le]

/-- A single signed interval refinement and the natural-number residue test
describe the same candidates in the half-open interval `[first, stop)`. -/
theorem refined_candidate_iff (candidate multiplier modulus lower upper first stop : Nat)
    (positiveMultiplier : 0 < multiplier) (positiveModulus : 0 < modulus)
    (upperBelow : upper < modulus) :
    ContainsAny
      (windowRefine [((first : Int), (stop : Int) - 1)]
        (multiplier : Int) (modulus : Int) (lower : Int) (upper : Int))
      (candidate : Int) ↔
        first ≤ candidate ∧ candidate < stop ∧
          lower ≤ (candidate * multiplier) % modulus ∧
            (candidate * multiplier) % modulus ≤ upper := by
  have positiveMultiplierInt : (0 : Int) < (multiplier : Int) := by
    exact_mod_cast positiveMultiplier
  have positiveModulusInt : (0 : Int) < (modulus : Int) := by
    exact_mod_cast positiveModulus
  have upperBelowInt : (upper : Int) < (modulus : Int) := by
    exact_mod_cast upperBelow
  rw [windowRefine_residue_iff
    [((first : Int), (stop : Int) - 1)]
    (multiplier : Int) (modulus : Int) (lower : Int) (upper : Int)
    (candidate : Int) positiveMultiplierInt positiveModulusInt
    (Int.natCast_nonneg candidate) (Int.natCast_nonneg lower) upperBelowInt]
  simp only [ContainsAny, List.mem_singleton, exists_eq_left, Contains]
  rw [signed_window_iff candidate multiplier modulus lower upper]
  omega

noncomputable def signedRefinedHits (multiplier modulus lower upper first stop : Nat) :
    Finset Nat := by
  classical
  exact (Finset.range stop).filter fun candidate =>
    ContainsAny
      (windowRefine [((first : Int), (stop : Int) - 1)]
        (multiplier : Int) (modulus : Int) (lower : Int) (upper : Int))
      (candidate : Int)

theorem signed_refined_hits_eq (multiplier modulus lower upper first stop : Nat)
    (positiveMultiplier : 0 < multiplier) (positiveModulus : 0 < modulus)
    (upperBelow : upper < modulus) :
    signedRefinedHits multiplier modulus lower upper first stop =
      windowHitsBetween multiplier modulus lower upper first stop := by
  classical
  apply Finset.ext
  intro candidate
  rw [window_hits_between_mem]
  simp only [signedRefinedHits, Finset.mem_filter, Finset.mem_range]
  rw [refined_candidate_iff candidate multiplier modulus lower upper first stop
    positiveMultiplier positiveModulus upperBelow]
  omega

/-- For one canonical signed interval, the existing exact interval refinement
has the same finite candidate count as two Euclidean floor-sum evaluations. -/
theorem signed_refined_count_eq_fast
    (multiplier modulus lower upper first stop : Nat)
    (positiveMultiplier : 0 < multiplier) (positiveModulus : 0 < modulus)
    (windowOrdered : lower ≤ upper) (upperBelow : upper < modulus)
    (intervalOrdered : first ≤ stop) :
    (signedRefinedHits multiplier modulus lower upper first stop).card =
      fastWindowCount stop modulus multiplier lower upper -
        fastWindowCount first modulus multiplier lower upper := by
  rw [signed_refined_hits_eq multiplier modulus lower upper first stop
    positiveMultiplier positiveModulus upperBelow]
  exact (fast_window_interval_correct multiplier modulus lower upper first stop
    positiveModulus windowOrdered upperBelow intervalOrdered).symm

noncomputable def signedRefinedHitsInt
    (multiplier modulus lower upper first stop : Int) : Finset Nat := by
  classical
  exact (Finset.range stop.toNat).filter fun candidate =>
    ContainsAny (windowRefine [(first, stop - 1)]
      multiplier modulus lower upper) (candidate : Int)

/-- The actual signed-integer refinement count agrees with the executable
natural-number evaluator throughout its canonical nonnegative domain. -/
theorem signed_refined_count_int
    (multiplier modulus lower upper first stop : Int)
    (positiveMultiplier : 0 < multiplier) (positiveModulus : 0 < modulus)
    (nonnegativeLower : 0 ≤ lower) (windowOrdered : lower ≤ upper)
    (upperBelow : upper < modulus) (nonnegativeFirst : 0 ≤ first)
    (intervalOrdered : first ≤ stop) :
    (signedRefinedHitsInt multiplier modulus lower upper first stop).card =
      fastWindowCount stop.toNat modulus.toNat multiplier.toNat
        lower.toNat upper.toNat -
      fastWindowCount first.toNat modulus.toNat multiplier.toNat
        lower.toNat upper.toNat := by
  have nonnegativeStop : 0 ≤ stop := by omega
  have nonnegativeUpper : 0 ≤ upper := by omega
  have castMultiplier : (multiplier.toNat : Int) = multiplier :=
    Int.toNat_of_nonneg (le_of_lt positiveMultiplier)
  have castModulus : (modulus.toNat : Int) = modulus :=
    Int.toNat_of_nonneg (le_of_lt positiveModulus)
  have castLower : (lower.toNat : Int) = lower :=
    Int.toNat_of_nonneg nonnegativeLower
  have castUpper : (upper.toNat : Int) = upper :=
    Int.toNat_of_nonneg nonnegativeUpper
  have castFirst : (first.toNat : Int) = first :=
    Int.toNat_of_nonneg nonnegativeFirst
  have castStop : (stop.toNat : Int) = stop :=
    Int.toNat_of_nonneg nonnegativeStop
  have sameHits :
      signedRefinedHitsInt multiplier modulus lower upper first stop =
        signedRefinedHits multiplier.toNat modulus.toNat lower.toNat
          upper.toNat first.toNat stop.toNat := by
    classical
    apply Finset.ext
    intro candidate
    simp only [signedRefinedHitsInt, signedRefinedHits,
      Finset.mem_filter, Finset.mem_range,
      castMultiplier, castModulus, castLower, castUpper, castFirst, castStop]
  rw [sameHits]
  apply signed_refined_count_eq_fast
  all_goals omega

end Cryptopals.PaddingSignedFastCount47
