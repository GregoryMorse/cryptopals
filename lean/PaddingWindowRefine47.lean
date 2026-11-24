import PaddingSignedResidue47

set_option autoImplicit false

namespace Cryptopals.PaddingWindowRefine47

open PaddingIntervals PaddingOracleHistory PaddingOracleHostRefine
open PaddingOracleHostMerge

/-- Inclusive refinement for an arbitrary target residue window. -/
def windowRange (interval : Interval)
    (multiplier quotient modulus lower upper : Int) : Interval :=
  (max interval.1 (ceilDiv (lower + quotient * modulus) multiplier),
   min interval.2 ((upper + quotient * modulus) / multiplier))

theorem windowRange_exact (interval : Interval)
    (multiplier quotient modulus lower upper message : Int)
    (positiveMultiplier : 0 < multiplier) :
    Contains (windowRange interval multiplier quotient modulus lower upper)
      message ↔
      Contains interval message ∧
        lower ≤ message * multiplier - quotient * modulus ∧
        message * multiplier - quotient * modulus ≤ upper := by
  have lowerBound := ceiling_division
    (lower + quotient * modulus) multiplier message positiveMultiplier
  have upperBound := Int.le_ediv_iff_mul_le
    (a := message) (b := upper + quotient * modulus) positiveMultiplier
  simp only [Contains, windowRange, Int.max_def, Int.min_def]
  split <;> split <;> omega

theorem window_quotient_bounds (interval : Interval)
    (multiplier quotient modulus lower upper message : Int)
    (positiveMultiplier : 0 < multiplier)
    (positiveModulus : 0 < modulus)
    (inside : Contains interval message)
    (accepted : lower ≤ message * multiplier - quotient * modulus ∧
      message * multiplier - quotient * modulus ≤ upper) :
    ceilDiv (interval.1 * multiplier - upper) modulus ≤ quotient ∧
      quotient ≤ (interval.2 * multiplier - lower) / modulus := by
  have leftScaled := Int.mul_le_mul_of_nonneg_right inside.1
    (by omega : 0 ≤ multiplier)
  have rightScaled := Int.mul_le_mul_of_nonneg_right inside.2
    (by omega : 0 ≤ multiplier)
  rw [ceiling_division _ _ _ positiveModulus,
    Int.le_ediv_iff_mul_le positiveModulus]
  omega

def WindowCandidateAfter (intervals : List Interval)
    (multiplier modulus lower upper message : Int) : Prop :=
  ∃ interval ∈ intervals, ∃ quotient,
    0 ≤ quotient ∧
    ceilDiv (interval.1 * multiplier - upper) modulus ≤ quotient ∧
    quotient ≤ (interval.2 * multiplier - lower) / modulus ∧
    Contains (windowRange interval multiplier quotient modulus lower upper)
      message

/-- The generalized interval formula represents exactly the candidates whose
    product residue lies in the chosen inclusive target window. -/
theorem windowCandidateAfter_iff (intervals : List Interval)
    (multiplier modulus lower upper message : Int)
    (positiveMultiplier : 0 < multiplier)
    (positiveModulus : 0 < modulus)
    (nonnegativeMessage : 0 ≤ message)
    (nonnegativeLower : 0 ≤ lower) (upperBelow : upper < modulus) :
    WindowCandidateAfter intervals multiplier modulus lower upper message ↔
      ContainsAny intervals message ∧
        lower ≤ (message * multiplier) % modulus ∧
        (message * multiplier) % modulus ≤ upper := by
  constructor
  · rintro ⟨interval, member, quotient, _, _, _, refined⟩
    have detail := (windowRange_exact interval multiplier quotient modulus
      lower upper message positiveMultiplier).mp refined
    have quotientExact : (message * multiplier) / modulus = quotient := by
      rw [Int.ediv_eq_iff_of_pos positiveModulus]
      omega
    have decomposition := Int.mul_ediv_add_emod (message * multiplier) modulus
    rw [quotientExact, Int.mul_comm modulus] at decomposition
    exact ⟨⟨interval, member, detail.1⟩, by omega⟩
  · rintro ⟨⟨interval, member, inside⟩, residueRange⟩
    let quotient := (message * multiplier) / modulus
    have decomposition := Int.mul_ediv_add_emod (message * multiplier) modulus
    rw [Int.mul_comm modulus] at decomposition
    have accepted : lower ≤ message * multiplier - quotient * modulus ∧
        message * multiplier - quotient * modulus ≤ upper := by
      dsimp only [quotient]
      omega
    have bounds := window_quotient_bounds interval multiplier quotient
      modulus lower upper message positiveMultiplier positiveModulus
      inside accepted
    have refined := (windowRange_exact interval multiplier quotient modulus
      lower upper message positiveMultiplier).mpr ⟨inside, accepted⟩
    have productNonnegative : 0 ≤ message * multiplier :=
      Int.mul_nonneg nonnegativeMessage (by omega)
    have quotientNonnegative : 0 ≤ quotient := by
      dsimp only [quotient]
      exact Int.ediv_nonneg productNonnegative (by omega)
    exact ⟨interval, member, quotient, quotientNonnegative,
      bounds.1, bounds.2, refined⟩

def windowRetain (interval : Interval)
    (multiplier quotient modulus lower upper : Int) : Option Interval :=
  let proposal := windowRange interval multiplier quotient modulus lower upper
  if proposal.1 ≤ proposal.2 then some proposal else none

def windowRefineOne (interval : Interval)
    (multiplier modulus lower upper : Int) : List Interval :=
  let first := max 0 (ceilDiv (interval.1 * multiplier - upper) modulus)
  let last := (interval.2 * multiplier - lower) / modulus
  (intRange first last).filterMap
    (fun quotient => windowRetain interval multiplier quotient modulus lower upper)

def windowRawRefine (intervals : List Interval)
    (multiplier modulus lower upper : Int) : List Interval :=
  intervals.flatMap
    (fun interval => windowRefineOne interval multiplier modulus lower upper)

private theorem int_max_le (first second upper : Int) :
    max first second ≤ upper ↔ first ≤ upper ∧ second ≤ upper := by
  simp only [Int.max_def]
  split <;> omega

theorem windowRawRefine_exact (intervals : List Interval)
    (multiplier modulus lower upper message : Int) :
    ContainsAny (windowRawRefine intervals multiplier modulus lower upper)
      message ↔
      WindowCandidateAfter intervals multiplier modulus lower upper message := by
  constructor
  · rintro ⟨proposal, member, inside⟩
    obtain ⟨interval, intervalMember, localMember⟩ :=
      List.mem_flatMap.mp member
    obtain ⟨quotient, quotientMember, proposalResult⟩ :=
      List.mem_filterMap.mp localMember
    have range := (intRange_mem _ _ quotient).mp quotientMember
    simp only [int_max_le] at range
    by_cases valid :
        (windowRange interval multiplier quotient modulus lower upper).1 ≤
          (windowRange interval multiplier quotient modulus lower upper).2
    · have equal : windowRange interval multiplier quotient modulus lower upper =
          proposal := by
        simpa only [windowRetain, valid, ite_true, Option.some.injEq] using
          proposalResult
      exact ⟨interval, intervalMember, quotient, range.1.1,
        range.1.2, range.2, equal.symm ▸ inside⟩
    · simp only [windowRetain, valid, ite_false, reduceCtorEq] at proposalResult
  · rintro ⟨interval, intervalMember, quotient, nonnegative,
      first, last, inside⟩
    have valid :
        (windowRange interval multiplier quotient modulus lower upper).1 ≤
          (windowRange interval multiplier quotient modulus lower upper).2 := by
      unfold Contains at inside
      omega
    refine ⟨windowRange interval multiplier quotient modulus lower upper,
      ?_, inside⟩
    apply List.mem_flatMap.mpr
    refine ⟨interval, intervalMember, ?_⟩
    apply List.mem_filterMap.mpr
    refine ⟨quotient, ?_, ?_⟩
    · exact (intRange_mem _ _ quotient).mpr
        ⟨(int_max_le _ _ _).mpr ⟨nonnegative, first⟩, last⟩
    · simp only [windowRetain, valid, ite_true]

def windowRefine (intervals : List Interval)
    (multiplier modulus lower upper : Int) : List Interval :=
  mergeSorted (sortIntervals
    (windowRawRefine intervals multiplier modulus lower upper))

theorem windowRefine_exact (intervals : List Interval)
    (multiplier modulus lower upper message : Int) :
    ContainsAny (windowRefine intervals multiplier modulus lower upper)
      message ↔
      WindowCandidateAfter intervals multiplier modulus lower upper message := by
  rw [windowRefine, mergeSorted_exact _ _ (sortIntervals_ordered _),
    sortIntervals_exact]
  exact windowRawRefine_exact intervals multiplier modulus lower upper message

theorem windowRefine_residue_iff (intervals : List Interval)
    (multiplier modulus lower upper message : Int)
    (positiveMultiplier : 0 < multiplier)
    (positiveModulus : 0 < modulus)
    (nonnegativeMessage : 0 ≤ message)
    (nonnegativeLower : 0 ≤ lower) (upperBelow : upper < modulus) :
    ContainsAny (windowRefine intervals multiplier modulus lower upper)
      message ↔
      ContainsAny intervals message ∧
        lower ≤ (message * multiplier) % modulus ∧
        (message * multiplier) % modulus ≤ upper := by
  rw [windowRefine_exact]
  exact windowCandidateAfter_iff intervals multiplier modulus lower upper
    message positiveMultiplier positiveModulus nonnegativeMessage
    nonnegativeLower upperBelow

/-- Exact finite interval refinement for a positive multiplier with a high
    target window representing a small negative modular multiplier. -/
def signedRefine (intervals : List Interval)
    (multiplier modulus b : Int) : List Interval :=
  windowRefine intervals multiplier modulus
    (modulus - 3 * b + 1) (modulus - 2 * b)

theorem signedRefine_exact (intervals : List Interval)
    (multiplier modulus b message : Int)
    (positiveMultiplier : 0 < multiplier)
    (positiveModulus : 0 < modulus) (positiveB : 0 < b)
    (threeB : 3 * b ≤ modulus)
    (nonnegativeMessage : 0 ≤ message) :
    ContainsAny (signedRefine intervals multiplier modulus b) message ↔
      ContainsAny intervals message ∧
        PrefixAccepted (message * (modulus - multiplier)) modulus b := by
  have residue := windowRefine_residue_iff intervals multiplier modulus
    (modulus - 3 * b + 1) (modulus - 2 * b) message
    positiveMultiplier positiveModulus nonnegativeMessage
    (by omega) (by omega)
  have reflection := PaddingSignedResidue47.reflected_prefix_iff
    message multiplier modulus b positiveModulus positiveB threeB
  constructor
  · intro member
    have exact := residue.mp member
    exact ⟨exact.1, reflection.mpr exact.2⟩
  · rintro ⟨inside, accepted⟩
    exact residue.mpr ⟨inside, reflection.mp accepted⟩

end Cryptopals.PaddingWindowRefine47
