import PaddingSymbolicNextState47

set_option autoImplicit false

namespace Cryptopals.PaddingSymbolicBoundary47

open PaddingSymbolicNextGeometry47 PaddingLinearSelectorFamily47

/-- At the first edge where the symbolic next hit is no longer below `b`,
    the reached anchored interval contains only two or three integers. -/
theorem boundary_width_one_or_two (b j : Int) (positiveJ : 1 ≤ j)
    (currentSmall : currentMultiplier j < b)
    (atBoundary : b ≤ nextMultiplier j) :
    1 ≤ currentWidth b j ∧ currentWidth b j ≤ 2 := by
  have currentPositive : 0 < currentMultiplier j := by
    dsimp [currentMultiplier]
    omega
  have currentLarge : 129 ≤ currentMultiplier j := by
    dsimp [currentMultiplier]
    omega
  have widthPositive : 1 ≤ currentWidth b j := by
    change 1 ≤ (b - 1) / currentMultiplier j
    exact (Int.le_ediv_iff_mul_le currentPositive).mpr (by omega)
  have widthAtMostTwo : currentWidth b j ≤ 2 := by
    by_contra contrary
    have three : 3 ≤ currentWidth b j := by omega
    have triple : 3 * currentMultiplier j ≤ b - 1 :=
      (Int.le_ediv_iff_mul_le currentPositive).mp three
    rw [next_multiplier_eq] at atBoundary
    omega
  exact ⟨widthPositive, widthAtMostTwo⟩

theorem boundary_next_bounds (b j : Int) (positiveJ : 1 ≤ j)
    (currentSmall : currentMultiplier j < b)
    (atBoundary : b ≤ nextMultiplier j) :
    129 < b ∧ b ≤ nextMultiplier j ∧
      nextMultiplier j ≤ 2 * b + 125 := by
  have currentLarge : 129 ≤ currentMultiplier j := by
    dsimp [currentMultiplier]
    omega
  rw [next_multiplier_eq] at atBoundary ⊢
  omega

/-- The next multiplier still belongs to the integer window, but the
    actual message `2b+1` now receives a negative oracle reply. -/
theorem boundary_hit_rejected (b j : Int) (positiveJ : 1 ≤ j)
    (currentSmall : currentMultiplier j < b)
    (atBoundary : b ≤ nextMultiplier j) :
    honestOracle b (nextMultiplier j) = false := by
  obtain ⟨largeB, targetAtLeastB, targetAtMost⟩ :=
    boundary_next_bounds b j positiveJ currentSmall atBoundary
  have product : (2 * b + 1) * nextMultiplier j =
      (2 * b + nextMultiplier j) + (256 * b) * nextIndex j := by
    simp [nextMultiplier, nextIndex, currentMultiplier]
    ring
  have residue : ((2 * b + 1) * nextMultiplier j) %
      (256 * b) = 2 * b + nextMultiplier j := by
    rw [product, Int.add_mul_emod_self_left]
    exact Int.emod_eq_of_lt (by omega) (by omega)
  unfold honestOracle
  rw [residue]
  simp [show ¬ 2 * b + nextMultiplier j < 3 * b by omega]

def midpointIndex (b : Int) : Int := (b + 253) / 256

def midpointProbe (b : Int) : Int := 1 + 128 * midpointIndex b

/-- A congruence-one probe in the upper half of the byte-width interval. -/
theorem midpoint_probe_bounds (b : Int) (largeB : 129 < b) :
    0 < midpointProbe b ∧ midpointProbe b < b ∧
      b ≤ 2 * midpointProbe b := by
  let k := midpointIndex b
  have division : (b + 253) / 256 = k := rfl
  rw [Int.ediv_eq_iff_of_pos (by omega : 0 < (256 : Int))] at division
  have lowerIndex : 1 ≤ k := by omega
  have positive : 0 < midpointProbe b := by
    change 0 < 1 + 128 * k
    omega
  have below : midpointProbe b < b := by
    change 1 + 128 * k < b
    by_cases large : 256 ≤ b
    · omega
    · omega
  have half : b ≤ 2 * midpointProbe b := by
    change b ≤ 2 * (1 + 128 * k)
    omega
  exact ⟨positive, below, half⟩

def candidateOracle (b residue multiplier : Int) : Bool :=
  decide (2 * b ≤ ((2 * b + residue) * multiplier) % (256 * b)) &&
    decide (((2 * b + residue) * multiplier) % (256 * b) < 3 * b)

theorem candidate_probe_law (b residue index : Int)
    (_positiveB : 0 < b) (nonnegativeResidue : 0 ≤ residue)
    (residueAtMostTwo : residue ≤ 2)
    (nonnegativeProbe : 0 ≤ 1 + 128 * index)
    (noWrap : 2 * b + 2 * (1 + 128 * index) < 256 * b) :
    candidateOracle b residue (1 + 128 * index) =
      decide (residue * (1 + 128 * index) < b) := by
  have product : (2 * b + residue) * (1 + 128 * index) =
      (2 * b + residue * (1 + 128 * index)) +
        (256 * b) * index := by ring
  have residueProductNonnegative :
      0 ≤ residue * (1 + 128 * index) :=
    Int.mul_nonneg nonnegativeResidue nonnegativeProbe
  have residueProductBound :
      residue * (1 + 128 * index) ≤ 2 * (1 + 128 * index) :=
    mul_le_mul_of_nonneg_right residueAtMostTwo nonnegativeProbe
  have remainder : ((2 * b + residue) * (1 + 128 * index)) %
      (256 * b) = 2 * b + residue * (1 + 128 * index) := by
    rw [product, Int.add_mul_emod_self_left]
    exact Int.emod_eq_of_lt (by omega) (by omega)
  unfold candidateOracle
  rw [remainder]
  simp [show 2 * b ≤ 2 * b + residue * (1 + 128 * index) by omega,
    show (2 * b + residue * (1 + 128 * index) < 3 * b) ↔
      (residue * (1 + 128 * index) < b) by omega]

theorem boundary_probe_law (b j residue : Int) (positiveJ : 1 ≤ j)
    (currentSmall : currentMultiplier j < b)
    (atBoundary : b ≤ nextMultiplier j)
    (nonnegativeResidue : 0 ≤ residue)
    (residueAtMostTwo : residue ≤ 2) :
    candidateOracle b residue (nextMultiplier j) =
      decide (residue * nextMultiplier j < b) := by
  obtain ⟨largeB, _, targetAtMost⟩ :=
    boundary_next_bounds b j positiveJ currentSmall atBoundary
  have targetPositive := next_multiplier_positive j positiveJ
  have noWrap : 2 * b + 2 * nextMultiplier j < 256 * b := by omega
  change candidateOracle b residue (1 + 128 * nextIndex j) =
    decide (residue * (1 + 128 * nextIndex j) < b)
  exact candidate_probe_law b residue (nextIndex j) (by omega)
    nonnegativeResidue residueAtMostTwo (by
      simpa only [nextMultiplier, currentMultiplier] using
        le_of_lt targetPositive)
    (by simpa only [nextMultiplier, currentMultiplier] using noWrap)

theorem midpoint_probe_law (b residue : Int) (largeB : 129 < b)
    (nonnegativeResidue : 0 ≤ residue)
    (residueAtMostTwo : residue ≤ 2) :
    candidateOracle b residue (midpointProbe b) =
      decide (residue * midpointProbe b < b) := by
  obtain ⟨positive, below, _⟩ := midpoint_probe_bounds b largeB
  have noWrap : 2 * b + 2 * midpointProbe b < 256 * b := by omega
  change candidateOracle b residue (1 + 128 * midpointIndex b) =
    decide (residue * (1 + 128 * midpointIndex b) < b)
  exact candidate_probe_law b residue (midpointIndex b) (by omega)
    nonnegativeResidue residueAtMostTwo (by
      simpa only [midpointProbe] using le_of_lt positive)
    (by simpa only [midpointProbe] using noWrap)

/-- The two probes uniquely label all candidates in the terminal interval. -/
theorem terminal_probe_signatures (b j : Int) (positiveJ : 1 ≤ j)
    (currentSmall : currentMultiplier j < b)
    (atBoundary : b ≤ nextMultiplier j) :
    (candidateOracle b 0 (nextMultiplier j),
      candidateOracle b 0 (midpointProbe b)) = (true, true) ∧
    (candidateOracle b 1 (nextMultiplier j),
      candidateOracle b 1 (midpointProbe b)) = (false, true) ∧
    (candidateOracle b 2 (nextMultiplier j),
      candidateOracle b 2 (midpointProbe b)) = (false, false) := by
  obtain ⟨largeB, targetAtLeastB, _⟩ :=
    boundary_next_bounds b j positiveJ currentSmall atBoundary
  obtain ⟨_, midpointBelow, midpointHalf⟩ := midpoint_probe_bounds b largeB
  have firstZero := boundary_probe_law b j 0 positiveJ currentSmall
    atBoundary (by omega) (by omega)
  have firstOne := boundary_probe_law b j 1 positiveJ currentSmall
    atBoundary (by omega) (by omega)
  have firstTwo := boundary_probe_law b j 2 positiveJ currentSmall
    atBoundary (by omega) (by omega)
  have secondZero := midpoint_probe_law b 0 largeB (by omega) (by omega)
  have secondOne := midpoint_probe_law b 1 largeB (by omega) (by omega)
  have secondTwo := midpoint_probe_law b 2 largeB (by omega) (by omega)
  rw [firstZero, firstOne, firstTwo, secondZero, secondOne, secondTwo]
  simp [show 0 < b by omega, show ¬ nextMultiplier j < b by omega,
    show ¬ 2 * nextMultiplier j < b by omega,
    show midpointProbe b < b by omega,
    show ¬ 2 * midpointProbe b < b by omega]

theorem candidate_one_is_honest (b multiplier : Int) :
    candidateOracle b 1 multiplier = honestOracle b multiplier := rfl

def terminalReadout (b : Int) (first second : Bool) : Int :=
  if first then 2 * b else if second then 2 * b + 1 else 2 * b + 2

/-- A two-reply decision for every candidate in the reached terminal interval. -/
theorem terminal_two_probe_recovery (b j residue : Int) (positiveJ : 1 ≤ j)
    (currentSmall : currentMultiplier j < b)
    (atBoundary : b ≤ nextMultiplier j)
    (nonnegativeResidue : 0 ≤ residue)
    (inside : residue ≤ currentWidth b j) :
    terminalReadout b
      (candidateOracle b residue (nextMultiplier j))
      (candidateOracle b residue (midpointProbe b)) = 2 * b + residue := by
  have width := boundary_width_one_or_two b j positiveJ currentSmall atBoundary
  have signatures := terminal_probe_signatures b j positiveJ currentSmall atBoundary
  have ⟨firstZero, secondZero⟩ :
      candidateOracle b 0 (nextMultiplier j) = true ∧
      candidateOracle b 0 (midpointProbe b) = true := by
    simpa only [Prod.mk.injEq] using signatures.1
  have ⟨firstOne, secondOne⟩ :
      candidateOracle b 1 (nextMultiplier j) = false ∧
      candidateOracle b 1 (midpointProbe b) = true := by
    simpa only [Prod.mk.injEq] using signatures.2.1
  have ⟨firstTwo, secondTwo⟩ :
      candidateOracle b 2 (nextMultiplier j) = false ∧
      candidateOracle b 2 (midpointProbe b) = false := by
    simpa only [Prod.mk.injEq] using signatures.2.2
  rcases (show residue = 0 ∨ residue = 1 ∨ residue = 2 by omega) with
      zero | oneOrTwo
  · subst residue
    simp [terminalReadout, firstZero]
  · rcases oneOrTwo with one | two
    · subst residue
      simp [terminalReadout, firstOne, secondOne]
    · subst residue
      simp [terminalReadout, firstTwo, secondTwo]

end Cryptopals.PaddingSymbolicBoundary47
