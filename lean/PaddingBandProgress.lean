import PaddingOracleHostRefine

set_option autoImplicit false

/-! Empty quotient bands cannot evade a query budget forever. This is a
geometric nonempty-band theorem; it does not promise an accepted oracle bit. -/
namespace Cryptopals.PaddingBandProgress
open PaddingIntervals PaddingOracleHostRefine

def milestoneQuotient (lower first : Int) : Int := lower * (first / lower + 1)
def milestoneMultiplier (lower first modulus : Int) : Int := modulus * (first / lower + 1) + 1

def band (lower upper modulus b quotient : Int) : List Int :=
  intRange (ceilDiv (2 * b + quotient * modulus) upper)
    ((3 * b - 1 + quotient * modulus) / lower)

theorem quotient_milestone_bounds (lower first : Int) (positive : 0 < lower) :
    first ≤ milestoneQuotient lower first ∧ milestoneQuotient lower first ≤ first + lower := by
  have decomposition := Int.mul_ediv_add_emod first lower
  have remainder := Int.emod_nonneg first (by omega : lower ≠ 0)
  have bound := Int.emod_lt_of_pos first positive
  unfold milestoneQuotient
  rw [Int.mul_add, Int.mul_one]
  omega

theorem multiplier_milestone_positive (lower first modulus : Int)
    (lowerPositive : 0 < lower) (firstNonnegative : 0 ≤ first) (modulusPositive : 0 < modulus) :
    0 < milestoneMultiplier lower first modulus := by
  have quotientNonnegative := Int.ediv_nonneg firstNonnegative (by omega : 0 ≤ lower)
  have productPositive := Int.mul_pos modulusPositive (by omega : 0 < first / lower + 1)
  unfold milestoneMultiplier
  omega

theorem milestone_residue (lower first modulus : Int) :
    lower * milestoneMultiplier lower first modulus - milestoneQuotient lower first * modulus = lower := by
  unfold milestoneMultiplier milestoneQuotient
  rw [Int.mul_add, Int.mul_one, Int.mul_assoc lower (first / lower + 1) modulus,
    Int.mul_comm (first / lower + 1) modulus]
  omega

theorem milestone_in_band (lower upper first modulus b : Int)
    (positiveB : 0 < b) (firstNonnegative : 0 ≤ first) (positiveModulus : 0 < modulus)
    (inside : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    milestoneMultiplier lower first modulus ∈ band lower upper modulus b (milestoneQuotient lower first) := by
  have lowerPositive : 0 < lower := by omega
  have multiplierPositive := multiplier_milestone_positive lower first modulus lowerPositive firstNonnegative positiveModulus
  have residual : 2 * b ≤ lower * milestoneMultiplier lower first modulus - milestoneQuotient lower first * modulus ∧
      lower * milestoneMultiplier lower first modulus - milestoneQuotient lower first * modulus < 3 * b := by
    rw [milestone_residue]
    omega
  have limits := bounded_multiplier_search (lower, upper) (milestoneMultiplier lower first modulus)
    (milestoneQuotient lower first) modulus b lower multiplierPositive lowerPositive ⟨Int.le_refl lower, inside.2.1⟩ residual
  exact (intRange_mem _ _ _).mpr limits

theorem nonempty_band_within_lower (lower upper first modulus b : Int)
    (positiveB : 0 < b) (firstNonnegative : 0 ≤ first) (positiveModulus : 0 < modulus)
    (inside : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    ∃ quotient ∈ intRange first (first + lower), band lower upper modulus b quotient ≠ [] := by
  have range := quotient_milestone_bounds lower first (by omega)
  refine ⟨milestoneQuotient lower first, (intRange_mem _ _ _).mpr range, ?_⟩
  have member := milestone_in_band lower upper first modulus b positiveB firstNonnegative positiveModulus inside
  intro empty
  rw [empty] at member
  cases member

theorem nonempty_band_within_three_b (lower upper first modulus b : Int)
    (positiveB : 0 < b) (firstNonnegative : 0 ≤ first) (positiveModulus : 0 < modulus)
    (inside : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    ∃ quotient ∈ intRange first (first + 3 * b - 1), band lower upper modulus b quotient ≠ [] := by
  obtain ⟨quotient, member, nonempty⟩ :=
    nonempty_band_within_lower lower upper first modulus b positiveB firstNonnegative positiveModulus inside
  have range := (intRange_mem _ _ _).mp member
  exact ⟨quotient, (intRange_mem _ _ _).mpr ⟨range.1, by omega⟩, nonempty⟩

theorem quotient_window_count (first b : Int) :
    (intRange first (first + 3 * b - 1)).length = (3 * b).toNat := by
  simp only [intRange, List.length_map, List.length_range]
  congr 1
  omega

theorem all_empty_window_impossible (lower upper first modulus b : Int)
    (positiveB : 0 < b) (firstNonnegative : 0 ≤ first) (positiveModulus : 0 < modulus)
    (inside : 2 * b ≤ lower ∧ lower ≤ upper ∧ upper < 3 * b) :
    ¬∀ quotient ∈ intRange first (first + 3 * b - 1), band lower upper modulus b quotient = [] := by
  obtain ⟨quotient, member, nonempty⟩ :=
    nonempty_band_within_three_b lower upper first modulus b positiveB firstNonnegative positiveModulus inside
  exact fun empty => nonempty (empty quotient member)

end Cryptopals.PaddingBandProgress
