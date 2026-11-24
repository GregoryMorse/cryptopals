import PaddingQuotientWidth47

set_option autoImplicit false

namespace Cryptopals.PaddingCanonicalMultiplier47

open PaddingIntervals PaddingOracleHistory PaddingOracleHostMerge
open PaddingOracleHostRefine PaddingQuotientWidth47

/-- Acceptance depends only on the multiplier's residue. -/
theorem prefix_multiplier_mod (message multiplier modulus b : Int) :
    PrefixAccepted (message * multiplier) modulus b ↔
      PrefixAccepted (message * (multiplier % modulus)) modulus b := by
  have same : (message * multiplier) % modulus =
      (message * (multiplier % modulus)) % modulus := by
    simp only [Int.mul_emod, Int.emod_emod]
  unfold PrefixAccepted
  rw [same]

/-- An accepted residue cannot be zero when the prefix interval starts
    strictly above zero. -/
theorem accepted_multiplier_remainder_positive
    (message multiplier modulus b : Int)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (accepted : PrefixAccepted (message * multiplier) modulus b) :
    0 < multiplier % modulus := by
  have nonnegative : 0 ≤ multiplier % modulus :=
    Int.emod_nonneg _ (by omega)
  by_cases positive : 0 < multiplier % modulus
  · exact positive
  · have zero : multiplier % modulus = 0 := by omega
    have reduced := (prefix_multiplier_mod message multiplier modulus b).mp accepted
    unfold PrefixAccepted at reduced
    simp only [zero, Int.mul_zero, Int.zero_emod] at reduced
    omega

/-- Canonical refinement is executable interval refinement at the residue
    multiplier. -/
def canonicalRefine (intervals : List Interval)
    (multiplier modulus b : Int) : List Interval :=
  refine intervals (multiplier % modulus) modulus b

/-- Normalizing a nonzero multiplier residue preserves the exact represented
    candidate set, under the same domain used by the existing refinement
    equivalence theorem. -/
theorem canonicalRefine_exact (intervals : List Interval)
    (multiplier modulus b message : Int)
    (positiveMultiplier : 0 < multiplier)
    (positiveRemainder : 0 < multiplier % modulus)
    (positiveModulus : 0 < modulus)
    (nonnegativeMessage : 0 ≤ message)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus) :
    ContainsAny (canonicalRefine intervals multiplier modulus b) message ↔
      ContainsAny (refine intervals multiplier modulus b) message := by
  have original := candidate_after_iff intervals multiplier modulus b message
    positiveMultiplier positiveModulus nonnegativeMessage positiveB threeB
  have canonical := candidate_after_iff intervals (multiplier % modulus)
    modulus b message positiveRemainder positiveModulus
    nonnegativeMessage positiveB threeB
  constructor
  · intro member
    have source := canonical.mp
      ((refine_exact intervals (multiplier % modulus) modulus b message).mp
        (show ContainsAny (refine intervals (multiplier % modulus) modulus b)
          message from member))
    exact (refine_exact intervals multiplier modulus b message).mpr
      (original.mpr ⟨source.1,
        (prefix_multiplier_mod message multiplier modulus b).mpr source.2⟩)
  · intro member
    have source := original.mp
      ((refine_exact intervals multiplier modulus b message).mp member)
    exact (refine_exact intervals (multiplier % modulus) modulus b message).mpr
      (canonical.mpr ⟨source.1,
        (prefix_multiplier_mod message multiplier modulus b).mp source.2⟩)

/-- An accepted designated value supplies the nonzero-residue premise once,
    so normalization preserves membership for every nonnegative candidate. -/
theorem canonicalRefine_exact_of_accepted (intervals : List Interval)
    (multiplier modulus b witness : Int)
    (positiveMultiplier : 0 < multiplier)
    (positiveModulus : 0 < modulus) (positiveB : 0 < b)
    (threeB : 3 * b ≤ modulus)
    (accepted : PrefixAccepted (witness * multiplier) modulus b) :
    ∀ message, 0 ≤ message →
      (ContainsAny (canonicalRefine intervals multiplier modulus b) message ↔
        ContainsAny (refine intervals multiplier modulus b) message) := by
  intro message nonnegativeMessage
  exact canonicalRefine_exact intervals multiplier modulus b message
    positiveMultiplier
    (accepted_multiplier_remainder_positive witness multiplier modulus b
      positiveB positiveModulus accepted)
    positiveModulus nonnegativeMessage positiveB threeB

/-- The normalized refinement is always within the capacity bound when its
    input intervals are valid; this does not require the original multiplier
    to be less than the modulus. -/
theorem canonicalRefine_length_le_capacity (intervals : List Interval)
    (multiplier modulus b : Int)
    (valid : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (positiveModulus : 0 < modulus) (widthLeModulus : b ≤ modulus) :
    (canonicalRefine intervals multiplier modulus b).length ≤
      intervalCapacity intervals := by
  have remainderNonnegative : 0 ≤ multiplier % modulus :=
    Int.emod_nonneg _ (by omega)
  have remainderBelow : multiplier % modulus < modulus :=
    Int.emod_lt_of_pos _ positiveModulus
  exact refine_length_le_capacity intervals (multiplier % modulus) modulus b
    valid positiveModulus remainderNonnegative remainderBelow widthLeModulus

theorem canonicalRefine_sort_comparisons_le_capacity_square
    (intervals : List Interval) (multiplier modulus b : Int)
    (valid : ∀ interval ∈ intervals, interval.1 ≤ interval.2)
    (positiveModulus : 0 < modulus) (widthLeModulus : b ≤ modulus) :
    (PaddingRefinementWork47.sortMeasured
      (rawRefine intervals (multiplier % modulus) modulus b)).2 ≤
        intervalCapacity intervals * intervalCapacity intervals := by
  have remainderNonnegative : 0 ≤ multiplier % modulus :=
    Int.emod_nonneg _ (by omega)
  have remainderBelow : multiplier % modulus < modulus :=
    Int.emod_lt_of_pos _ positiveModulus
  exact refine_sort_comparisons_le_capacity_square intervals
    (multiplier % modulus) modulus b valid positiveModulus
    remainderNonnegative remainderBelow widthLeModulus

/-- A mathematical replacement for the selected transition: retain the
    original reported multiplier and query accounting, but refine at its
    canonical residue. The current executable controller does not yet call
    this function. -/
def canonicalSelectedStep (modulus b : Int)
    (state : PaddingOracleSourceTrace.State)
    (selection : PaddingSourceSingle.Search) (hit : Int) :
    PaddingOracleSourceTrace.Step :=
  ⟨selection.bands, hit,
    canonicalRefine state.intervals hit modulus b,
    state.queries + selection.calls⟩

theorem canonicalSelectedStep_capacity (modulus b : Int)
    (state : PaddingOracleSourceTrace.State)
    (selection : PaddingSourceSingle.Search) (hit : Int)
    (valid : ∀ interval ∈ state.intervals, interval.1 ≤ interval.2)
    (positiveModulus : 0 < modulus) (widthLeModulus : b ≤ modulus) :
    (canonicalSelectedStep modulus b state selection hit).after.length ≤
      intervalCapacity state.intervals := by
  exact canonicalRefine_length_le_capacity state.intervals hit modulus b
    valid positiveModulus widthLeModulus

theorem canonicalSelectedStep_membership (modulus b : Int)
    (state : PaddingOracleSourceTrace.State)
    (selection : PaddingSourceSingle.Search) (hit witness : Int)
    (positiveHit : 0 < hit)
    (positiveModulus : 0 < modulus) (positiveB : 0 < b)
    (threeB : 3 * b ≤ modulus)
    (accepted : PrefixAccepted (witness * hit) modulus b) :
    ∀ message, 0 ≤ message →
      (ContainsAny (canonicalSelectedStep modulus b state selection hit).after
          message ↔
        ContainsAny (PaddingSourceController.selectedStep modulus b state
          selection hit).after message) := by
  intro message nonnegativeMessage
  exact (canonicalRefine_exact_of_accepted state.intervals hit modulus b
    witness positiveHit positiveModulus positiveB threeB accepted)
      message nonnegativeMessage

end Cryptopals.PaddingCanonicalMultiplier47
