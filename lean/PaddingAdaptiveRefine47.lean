import PaddingWindowWork47

set_option autoImplicit false

namespace Cryptopals.PaddingAdaptiveRefine47

open PaddingIntervals PaddingOracleHistory PaddingOracleHostRefine
open PaddingOracleHostMerge PaddingRefinementWork47
open PaddingWindowRefine47 PaddingWindowWork47

/-- Count both mathematically equivalent quotient scans before choosing a
    representative of the accepted multiplier. -/
def adaptiveProposalCount (intervals : List Interval)
    (multiplier modulus b : Int) : Nat :=
  min (proposalCount intervals multiplier modulus b)
    (signedProposalCount intervals (modulus - multiplier) modulus b)

def adaptiveRefine (intervals : List Interval)
    (multiplier modulus b : Int) : List Interval :=
  if signedProposalCount intervals (modulus - multiplier) modulus b <
      proposalCount intervals multiplier modulus b then
    signedRefine intervals (modulus - multiplier) modulus b
  else
    refine intervals multiplier modulus b

/-- The branch decision changes the representation and its cost, not the set
    of accepted candidate messages. -/
theorem adaptiveRefine_exact (intervals : List Interval)
    (multiplier modulus b message : Int)
    (positiveMultiplier : 0 < multiplier)
    (belowModulus : multiplier < modulus)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (nonnegativeMessage : 0 ≤ message) :
    ContainsAny (adaptiveRefine intervals multiplier modulus b) message ↔
      ContainsAny intervals message ∧
        PrefixAccepted (message * multiplier) modulus b := by
  by_cases useSigned :
      signedProposalCount intervals (modulus - multiplier) modulus b <
        proposalCount intervals multiplier modulus b
  · rw [adaptiveRefine, ite_eq_left useSigned]
    have exact := signedRefine_exact intervals (modulus - multiplier)
      modulus b message (by omega) (by omega) positiveB threeB
      nonnegativeMessage
    have same : modulus - (modulus - multiplier) = multiplier := by omega
    simpa only [same] using exact
  · rw [adaptiveRefine, ite_eq_right useSigned, refine_exact]
    exact candidate_after_iff intervals multiplier modulus b message
      positiveMultiplier (by omega) nonnegativeMessage positiveB threeB

/-- The cheaper representation can replace the ordinary one at any finite
    successful transition without changing the complete history invariant. -/
theorem adaptiveRefine_represents (intervals : List Interval)
    (history : List Int) (multiplier modulus b : Int)
    (positiveMultiplier : 0 < multiplier)
    (belowModulus : multiplier < modulus)
    (positiveB : 0 < b) (threeB : 3 * b ≤ modulus)
    (old : Represents intervals history modulus b) :
    Represents (adaptiveRefine intervals multiplier modulus b)
      (multiplier :: history) modulus b := by
  intro message range
  rw [adaptiveRefine_exact intervals multiplier modulus b message
    positiveMultiplier belowModulus positiveB threeB range.1,
    old message range]
  simp only [Matches, List.mem_cons]
  constructor
  · rintro ⟨⟨initial, previous⟩, current⟩
    exact ⟨initial, by
      intro value member
      rcases member with equal | tail
      · simpa [equal] using current
      · exact previous value tail⟩
  · rintro ⟨initial, all⟩
    exact ⟨⟨initial, fun value member => all value (Or.inr member)⟩,
      all multiplier (Or.inl rfl)⟩

theorem adaptiveRefine_length_le (intervals : List Interval)
    (multiplier modulus b : Int) :
    (adaptiveRefine intervals multiplier modulus b).length ≤
      adaptiveProposalCount intervals multiplier modulus b := by
  have raw := refine_length_le intervals multiplier modulus b
  have signed := signedRefine_length_le intervals
    (modulus - multiplier) modulus b
  by_cases useSigned :
      signedProposalCount intervals (modulus - multiplier) modulus b <
        proposalCount intervals multiplier modulus b
  · rw [adaptiveRefine, ite_eq_left useSigned]
    unfold adaptiveProposalCount
    omega
  · rw [adaptiveRefine, ite_eq_right useSigned]
    unfold adaptiveProposalCount
    omega

/-- Insertion-sort work for exactly the branch selected above. -/
def adaptiveSortComparisons (intervals : List Interval)
    (multiplier modulus b : Int) : Nat :=
  if signedProposalCount intervals (modulus - multiplier) modulus b <
      proposalCount intervals multiplier modulus b then
    (sortMeasured (windowRawRefine intervals (modulus - multiplier)
      modulus (modulus - 3 * b + 1) (modulus - 2 * b))).2
  else
    (sortMeasured (rawRefine intervals multiplier modulus b)).2

theorem adaptiveSort_comparisons_le (intervals : List Interval)
    (multiplier modulus b : Int) :
    adaptiveSortComparisons intervals multiplier modulus b ≤
      adaptiveProposalCount intervals multiplier modulus b *
        adaptiveProposalCount intervals multiplier modulus b := by
  have raw := refine_sort_comparisons_le intervals multiplier modulus b
  have signed := windowSort_comparisons_le intervals
    (modulus - multiplier) modulus (modulus - 3 * b + 1)
    (modulus - 2 * b)
  by_cases useSigned :
      signedProposalCount intervals (modulus - multiplier) modulus b <
        proposalCount intervals multiplier modulus b
  · rw [adaptiveSortComparisons, ite_eq_left useSigned]
    change (sortMeasured (windowRawRefine intervals (modulus - multiplier)
      modulus (modulus - 3 * b + 1) (modulus - 2 * b))).2 ≤ _
    change (sortMeasured (windowRawRefine intervals (modulus - multiplier)
      modulus (modulus - 3 * b + 1) (modulus - 2 * b))).2 ≤
        signedProposalCount intervals (modulus - multiplier) modulus b *
          signedProposalCount intervals (modulus - multiplier) modulus b at signed
    simpa [adaptiveProposalCount,
      Nat.min_eq_right (Nat.le_of_lt useSigned)] using signed
  · rw [adaptiveSortComparisons, ite_eq_right useSigned]
    simpa [adaptiveProposalCount,
      Nat.min_eq_left (Nat.le_of_not_gt useSigned)] using raw

/-- On the accepted unit family where the old quotient scan grows with the
    interval width, the adaptive branch selects the one-position reflection. -/
theorem edge_adaptive_selects_signed (b : Int) (largeB : 3 ≤ b) :
    let modulus := PaddingQuotientLower47.edgeModulus b
    let multiplier := PaddingQuotientLower47.edgeMultiplier b
    let intervals := [PaddingQuotientLower47.edgeInterval b]
    adaptiveProposalCount intervals multiplier modulus b = 1 ∧
      (adaptiveRefine intervals multiplier modulus b).length ≤ 1 ∧
      ContainsAny (adaptiveRefine intervals multiplier modulus b) (2 * b) ∧
      adaptiveSortComparisons intervals multiplier modulus b ≤ 1 := by
  have large : 2 ≤ b := by omega
  have signedOne := edge_signed_proposal_count_one b large
  have rawLower := PaddingQuotientLower47.edge_quotient_count_lower b large
  have reflected : PaddingQuotientLower47.edgeModulus b -
      PaddingQuotientLower47.edgeMultiplier b = 32767 := by
    dsimp only [PaddingQuotientLower47.edgeMultiplier]
    omega
  have chooseSigned :
      signedProposalCount [PaddingQuotientLower47.edgeInterval b]
        (PaddingQuotientLower47.edgeModulus b -
          PaddingQuotientLower47.edgeMultiplier b)
        (PaddingQuotientLower47.edgeModulus b) b <
      proposalCount [PaddingQuotientLower47.edgeInterval b]
        (PaddingQuotientLower47.edgeMultiplier b)
        (PaddingQuotientLower47.edgeModulus b) b := by
    rw [reflected, signedOne]
    simp only [proposalCount, Nat.add_zero]
    omega
  have count : adaptiveProposalCount
      [PaddingQuotientLower47.edgeInterval b]
      (PaddingQuotientLower47.edgeMultiplier b)
      (PaddingQuotientLower47.edgeModulus b) b = 1 := by
    unfold adaptiveProposalCount
    rw [Nat.min_eq_right (Nat.le_of_lt chooseSigned), reflected, signedOne]
  have stored := adaptiveRefine_length_le
    [PaddingQuotientLower47.edgeInterval b]
    (PaddingQuotientLower47.edgeMultiplier b)
    (PaddingQuotientLower47.edgeModulus b) b
  have sorted := adaptiveSort_comparisons_le
    [PaddingQuotientLower47.edgeInterval b]
    (PaddingQuotientLower47.edgeMultiplier b)
    (PaddingQuotientLower47.edgeModulus b) b
  have retained := (edge_signed_step_small_and_sound b large).2
  have selected : adaptiveRefine [PaddingQuotientLower47.edgeInterval b]
      (PaddingQuotientLower47.edgeMultiplier b)
      (PaddingQuotientLower47.edgeModulus b) b =
      signedRefine [PaddingQuotientLower47.edgeInterval b] 32767
        (PaddingQuotientLower47.edgeModulus b) b := by
    rw [adaptiveRefine, ite_eq_left chooseSigned, reflected]
  rw [count] at stored sorted
  exact ⟨count, by omega, by simpa [selected] using retained, by simpa using sorted⟩

end Cryptopals.PaddingAdaptiveRefine47
