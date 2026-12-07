import ConcreteChallenge60Base
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false
set_option linter.style.haveILetI false

/-! Enumerate prime-order curve points by successive additions of the
already certified challenge-66 base point. All candidates through the
`2^26` coordinate budget are valid, nonzero, pairwise distinct and retain
the full prime order. This offers a mathematical full-width candidate
source without Tonelli lifting or low-order rejection. The current hosts
still use sequential x coordinates. -/
namespace Cryptopals.Fault66GeneratorCandidates

open Cryptopals.ConcreteCurve

private abbrev Point := (curve 11279326).Point
private abbrev order : Nat := challenge60Order

def candidate (index : Nat) : Point :=
  (index + 1) • challenge60BasePoint

theorem range_fits_order : 2 ^ 26 < order := by decide

theorem candidate_nonzero (index : Nat) (within : index + 1 < order) :
    candidate index ≠ 0 := by
  intro zero
  have divisor : order ∣ index + 1 := by
    change challenge60Order ∣ index + 1
    rw [← challenge60_base_exact_order]
    exact (addOrderOf_dvd_iff_nsmul_eq_zero).mpr
      (by simpa only [candidate] using zero)
  obtain ⟨factor, same⟩ := divisor
  have positive : 0 < factor := by
    by_contra absent
    have : factor = 0 := by omega
    simp [this] at same
  have orderPositive : 0 < order := by decide
  have atleast : order ≤ order * factor := by
    have one : 1 ≤ factor := by omega
    simpa only [mul_one] using Nat.mul_le_mul_left order one
  omega

theorem candidate_period (index : Nat) :
    order • candidate index = 0 := by
  have basePeriod : order • challenge60BasePoint = 0 :=
    challenge60_base_period
  unfold candidate
  rw [← mul_nsmul, Nat.mul_comm, mul_nsmul, basePeriod]
  simp

theorem candidate_prime_order (index : Nat)
    (within : index + 1 < order) :
    addOrderOf (candidate index) = order := by
  letI : Fact order.Prime :=
    ⟨by simpa [order, challenge60Order] using
      PrattOrder.prime_29246302889428143187362802287225875743⟩
  exact addOrderOf_eq_prime (candidate_period index)
    (candidate_nonzero index within)

theorem candidates_distinct (first second : Nat)
    (hf : first + 1 < order) (hs : second + 1 < order)
    (same : candidate first = candidate second) :
    first = second := by
  have congruent := (nsmul_eq_nsmul_iff_modEq).mp same
  rw [challenge60_base_exact_order] at congruent
  have equal : first + 1 = second + 1 := by
    simpa only [Nat.ModEq, Nat.mod_eq_of_lt hf,
      Nat.mod_eq_of_lt hs] using congruent
  omega

theorem full_width_candidate_admission (index : Nat)
    (within : index < 2 ^ 26 - 1) :
    candidate index ≠ 0 ∧
    addOrderOf (candidate index) = order := by
  have size : index + 1 < order := by
    have bound := range_fits_order
    omega
  exact ⟨candidate_nonzero index size, candidate_prime_order index size⟩

theorem candidate_successor (index : Nat) :
    candidate (index + 1) = candidate index + challenge60BasePoint := by
  simp [candidate, add_nsmul, two_nsmul, add_assoc]

end Cryptopals.Fault66GeneratorCandidates
