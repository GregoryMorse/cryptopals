import PaddingQuotientLower47

set_option autoImplicit false

namespace Cryptopals.PaddingSignedResidue47

open PaddingIntervals

/-- Multiplication by `n - k` has the reflected residue of multiplication
    by `k`, including the zero-residue case. -/
theorem reflected_mod_eq (value multiplier modulus : Int) :
    (value * (modulus - multiplier)) % modulus =
      (modulus - (value * multiplier) % modulus) % modulus := by
  have decomposition : value * multiplier =
      ((value * multiplier) / modulus) * modulus +
        (value * multiplier) % modulus := by
    have exact := Int.mul_ediv_add_emod (value * multiplier) modulus
    rw [Int.mul_comm modulus] at exact
    omega
  have reflected : value * (modulus - multiplier) =
      (modulus - (value * multiplier) % modulus) +
        (value - (value * multiplier) / modulus - 1) * modulus := by
    simp only [Int.mul_sub, Int.sub_mul, Int.one_mul]
    omega
  rw [reflected, Int.add_mul_emod_self_right]

/-- The small positive multiplier `k` and a reflected high target window
    describe exactly the same accepted residues as `n - k` and the usual
    low prefix window. -/
theorem reflected_prefix_iff (value multiplier modulus b : Int)
    (positiveModulus : 0 < modulus) (positiveB : 0 < b)
    (width : 3 * b ≤ modulus) :
    PrefixAccepted (value * (modulus - multiplier)) modulus b ↔
      modulus - 3 * b + 1 ≤ (value * multiplier) % modulus ∧
        (value * multiplier) % modulus ≤ modulus - 2 * b := by
  let residue := (value * multiplier) % modulus
  have nonnegative : 0 ≤ residue := Int.emod_nonneg _ (by omega)
  have below : residue < modulus := Int.emod_lt_of_pos _ positiveModulus
  have reflected := reflected_mod_eq value multiplier modulus
  by_cases zero : residue = 0
  · have zeroImage : (modulus - residue) % modulus = 0 := by
      rw [zero, Int.sub_zero, Int.emod_self]
    unfold PrefixAccepted
    rw [reflected, zeroImage]
    dsimp only [residue] at zero
    omega
  · have positive : 0 < residue := by omega
    have image : (modulus - residue) % modulus = modulus - residue :=
      Int.emod_eq_of_lt (by omega) (by omega)
    unfold PrefixAccepted
    rw [reflected, image]
    dsimp only [residue] at *
    omega

/-- Quotient positions for the reflected high target window, using the
    positive magnitude of a negative modular multiplier. -/
def reflectedQuotientCount (interval : Interval)
    (multiplier modulus b : Int) : Nat :=
  let lower := modulus - 3 * b + 1
  let upper := modulus - 2 * b
  let first := max 0 (ceilDiv (interval.1 * multiplier - upper) modulus)
  let last := (interval.2 * multiplier - lower) / modulus
  (last - first + 1).toNat

theorem reflected_count_eq_range_length (interval : Interval)
    (multiplier modulus b : Int) :
    (PaddingOracleHostRefine.intRange
      (max 0 (ceilDiv (interval.1 * multiplier - (modulus - 2 * b)) modulus))
      ((interval.2 * multiplier - (modulus - 3 * b + 1)) / modulus)).length =
        reflectedQuotientCount interval multiplier modulus b := by
  exact PaddingRefinementWork47.intRange_length _ _

theorem edge_reflected_prefix_iff (value b : Int) (largeB : 2 ≤ b) :
    PrefixAccepted (value * PaddingQuotientLower47.edgeMultiplier b)
      (PaddingQuotientLower47.edgeModulus b) b ↔
      PaddingQuotientLower47.edgeModulus b - 3 * b + 1 ≤
        (value * 32767) % PaddingQuotientLower47.edgeModulus b ∧
      (value * 32767) % PaddingQuotientLower47.edgeModulus b ≤
        PaddingQuotientLower47.edgeModulus b - 2 * b := by
  have positiveModulus :=
    (PaddingQuotientLower47.edge_multiplier_canonical b largeB).2.2
  have threeB : 3 * b ≤ PaddingQuotientLower47.edgeModulus b := by
    dsimp [PaddingQuotientLower47.edgeModulus]
    omega
  exact reflected_prefix_iff value 32767
    (PaddingQuotientLower47.edgeModulus b) b positiveModulus
    (by omega) threeB

/-- The signed representative inspects exactly one quotient position on
    the family where the original raw loop needs at least `b - 1`. -/
theorem edge_reflected_quotient_count_one (b : Int) (largeB : 2 ≤ b) :
    reflectedQuotientCount (PaddingQuotientLower47.edgeInterval b)
      32767 (PaddingQuotientLower47.edgeModulus b) b = 1 := by
  have positiveModulus :=
    (PaddingQuotientLower47.edge_multiplier_canonical b largeB).2.2
  have lowNumerator : 2 * b * 32767 -
      (PaddingQuotientLower47.edgeModulus b - 2 * b) = -1 := by
    dsimp [PaddingQuotientLower47.edgeModulus]
    omega
  have highNumerator : (3 * b - 1) * 32767 -
      (PaddingQuotientLower47.edgeModulus b - 3 * b + 1) =
        32768 * b - 32769 := by
    dsimp [PaddingQuotientLower47.edgeModulus]
    omega
  have lowZero : ceilDiv (-1) (PaddingQuotientLower47.edgeModulus b) = 0 := by
    unfold ceilDiv
    have division : 1 / PaddingQuotientLower47.edgeModulus b = 0 := by
      rw [Int.ediv_eq_iff_of_pos positiveModulus]
      dsimp [PaddingQuotientLower47.edgeModulus]
      omega
    change -(1 / PaddingQuotientLower47.edgeModulus b) = 0
    rw [division]
    omega
  have highZero : (32768 * b - 32769) /
      PaddingQuotientLower47.edgeModulus b = 0 := by
    rw [Int.ediv_eq_iff_of_pos positiveModulus]
    dsimp [PaddingQuotientLower47.edgeModulus]
    omega
  simp only [reflectedQuotientCount, PaddingQuotientLower47.edgeInterval,
    lowNumerator, highNumerator, lowZero, highZero]
  omega

theorem accepted_unit_reflection_work_family (turns : Int)
    (positiveTurns : 0 < turns) :
    let b := 32767 * turns
    let modulus := PaddingQuotientLower47.edgeModulus b
    let multiplier := PaddingQuotientLower47.edgeMultiplier b
    PrefixAccepted ((2 * b) * multiplier) modulus b ∧
      (multiplier * (65536 * turns)) % modulus = 1 ∧
      (b - 1).toNat ≤
        PaddingRefinementWork47.quotientCount
          (PaddingQuotientLower47.edgeInterval b) multiplier modulus b ∧
      reflectedQuotientCount (PaddingQuotientLower47.edgeInterval b)
        32767 modulus b = 1 := by
  have largeB : 2 ≤ 32767 * turns := by omega
  exact ⟨PaddingQuotientLower47.edge_accepted (32767 * turns) largeB,
    PaddingQuotientLower47.edge_unit_witness turns positiveTurns,
    PaddingQuotientLower47.edge_quotient_count_lower
      (32767 * turns) largeB,
    edge_reflected_quotient_count_one (32767 * turns) largeB⟩

end Cryptopals.PaddingSignedResidue47
