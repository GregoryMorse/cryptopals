import PaddingWindowRefine47

set_option autoImplicit false

namespace Cryptopals.PaddingWindowWork47

open PaddingIntervals PaddingOracleHistory PaddingOracleHostRefine
open PaddingOracleHostMerge PaddingWindowRefine47
open PaddingRefinementWork47

/-- Exact number of quotient positions entered by one generalized window
    refinement before empty proposals are filtered. -/
def windowQuotientCount (interval : Interval)
    (multiplier modulus lower upper : Int) : Nat :=
  let first := max 0 (ceilDiv (interval.1 * multiplier - upper) modulus)
  let last := (interval.2 * multiplier - lower) / modulus
  (last - first + 1).toNat

def windowProposalCount : List Interval → Int → Int → Int → Int → Nat
  | [], _, _, _, _ => 0
  | interval :: rest, multiplier, modulus, lower, upper =>
      windowQuotientCount interval multiplier modulus lower upper +
        windowProposalCount rest multiplier modulus lower upper

theorem windowRefineOne_length_le (interval : Interval)
    (multiplier modulus lower upper : Int) :
    (windowRefineOne interval multiplier modulus lower upper).length ≤
      windowQuotientCount interval multiplier modulus lower upper := by
  unfold windowRefineOne windowQuotientCount
  simpa only [intRange_length] using
    filterMap_length_le
      (fun quotient => windowRetain interval multiplier quotient modulus
        lower upper)
      (intRange
        (max 0 (ceilDiv (interval.1 * multiplier - upper) modulus))
        ((interval.2 * multiplier - lower) / modulus))

theorem windowRawRefine_length_le (intervals : List Interval)
    (multiplier modulus lower upper : Int) :
    (windowRawRefine intervals multiplier modulus lower upper).length ≤
      windowProposalCount intervals multiplier modulus lower upper := by
  induction intervals with
  | nil => simp [windowRawRefine, windowProposalCount]
  | cons interval rest ih =>
      simp only [windowRawRefine, List.flatMap_cons, List.length_append,
        windowProposalCount]
      change (windowRefineOne interval multiplier modulus lower upper).length +
        (windowRawRefine rest multiplier modulus lower upper).length ≤
          windowQuotientCount interval multiplier modulus lower upper +
            windowProposalCount rest multiplier modulus lower upper
      have one := windowRefineOne_length_le interval multiplier modulus lower upper
      omega

theorem windowRefine_length_le (intervals : List Interval)
    (multiplier modulus lower upper : Int) :
    (windowRefine intervals multiplier modulus lower upper).length ≤
      windowProposalCount intervals multiplier modulus lower upper := by
  change (mergeSorted (sortIntervals
    (windowRawRefine intervals multiplier modulus lower upper))).length ≤ _
  calc
    _ ≤ (sortIntervals (windowRawRefine intervals multiplier modulus
          lower upper)).length := mergeSorted_length_le _
    _ = (windowRawRefine intervals multiplier modulus lower upper).length :=
      sortIntervals_length _
    _ ≤ _ := windowRawRefine_length_le intervals multiplier modulus lower upper

theorem windowSort_comparisons_le (intervals : List Interval)
    (multiplier modulus lower upper : Int) :
    (sortMeasured (windowRawRefine intervals multiplier modulus
      lower upper)).2 ≤
        windowProposalCount intervals multiplier modulus lower upper *
          windowProposalCount intervals multiplier modulus lower upper := by
  have sorted := sortMeasured_count_le_square
    (windowRawRefine intervals multiplier modulus lower upper)
  have raw := windowRawRefine_length_le intervals multiplier modulus lower upper
  exact Nat.le_trans sorted (Nat.mul_le_mul raw raw)

def signedProposalCount (intervals : List Interval)
    (multiplier modulus b : Int) : Nat :=
  windowProposalCount intervals multiplier modulus
    (modulus - 3 * b + 1) (modulus - 2 * b)

theorem signedRefine_length_le (intervals : List Interval)
    (multiplier modulus b : Int) :
    (signedRefine intervals multiplier modulus b).length ≤
      signedProposalCount intervals multiplier modulus b := by
  exact windowRefine_length_le intervals multiplier modulus
    (modulus - 3 * b + 1) (modulus - 2 * b)

theorem edge_signed_proposal_count_one (b : Int) (largeB : 2 ≤ b) :
    signedProposalCount [PaddingQuotientLower47.edgeInterval b]
      32767 (PaddingQuotientLower47.edgeModulus b) b = 1 := by
  simp only [signedProposalCount, windowProposalCount, Nat.add_zero]
  change PaddingSignedResidue47.reflectedQuotientCount
    (PaddingQuotientLower47.edgeInterval b) 32767
    (PaddingQuotientLower47.edgeModulus b) b = 1
  exact PaddingSignedResidue47.edge_reflected_quotient_count_one b largeB

theorem edge_signed_sort_comparisons_le_one (b : Int) (largeB : 2 ≤ b) :
    (sortMeasured (windowRawRefine
      [PaddingQuotientLower47.edgeInterval b] 32767
      (PaddingQuotientLower47.edgeModulus b)
      (PaddingQuotientLower47.edgeModulus b - 3 * b + 1)
      (PaddingQuotientLower47.edgeModulus b - 2 * b))).2 ≤ 1 := by
  have bound := windowSort_comparisons_le
    [PaddingQuotientLower47.edgeInterval b] 32767
    (PaddingQuotientLower47.edgeModulus b)
    (PaddingQuotientLower47.edgeModulus b - 3 * b + 1)
    (PaddingQuotientLower47.edgeModulus b - 2 * b)
  have count := edge_signed_proposal_count_one b largeB
  change windowProposalCount [PaddingQuotientLower47.edgeInterval b]
    32767 (PaddingQuotientLower47.edgeModulus b)
    (PaddingQuotientLower47.edgeModulus b - 3 * b + 1)
    (PaddingQuotientLower47.edgeModulus b - 2 * b) = 1 at count
  rw [count] at bound
  simpa using bound

/-- The same accepted family that makes the old loop width-proportional
    produces at most one retained interval in the generalized signed route,
    and that interval still represents the designated value. -/
theorem edge_signed_step_small_and_sound (b : Int) (largeB : 2 ≤ b) :
    let modulus := PaddingQuotientLower47.edgeModulus b
    let intervals := [PaddingQuotientLower47.edgeInterval b]
    (signedRefine intervals 32767 modulus b).length ≤ 1 ∧
      ContainsAny (signedRefine intervals 32767 modulus b) (2 * b) := by
  have count := edge_signed_proposal_count_one b largeB
  have stored := signedRefine_length_le
    [PaddingQuotientLower47.edgeInterval b] 32767
    (PaddingQuotientLower47.edgeModulus b) b
  have positiveModulus :=
    (PaddingQuotientLower47.edge_multiplier_canonical b largeB).2.2
  have threeB : 3 * b ≤ PaddingQuotientLower47.edgeModulus b := by
    dsimp [PaddingQuotientLower47.edgeModulus]
    omega
  have initial : ContainsAny [PaddingQuotientLower47.edgeInterval b]
      (2 * b) := by
    refine ⟨PaddingQuotientLower47.edgeInterval b, by simp, ?_⟩
    dsimp [Contains, PaddingQuotientLower47.edgeInterval]
    omega
  have retained := (signedRefine_exact
    [PaddingQuotientLower47.edgeInterval b] 32767
    (PaddingQuotientLower47.edgeModulus b) b (2 * b)
    (by omega) positiveModulus (by omega) threeB (by omega)).mpr
      ⟨initial, PaddingQuotientLower47.edge_accepted b largeB⟩
  exact ⟨by omega, retained⟩

end Cryptopals.PaddingWindowWork47
