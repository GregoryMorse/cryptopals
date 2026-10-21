import SEAThreeEtaParameter

import Mathlib.Tactic

set_option autoImplicit false

/-! Exact branch values of the level-three eta Hauptmodul. This isolates
the exceptional j-invariants before identifying the four algebraic
parameter roots with actual order-three cyclic kernels. -/
namespace Cryptopals.SEAThreeEtaBranch

open Polynomial Cryptopals.SEAThreeEtaParameter

theorem relation_derivative_eval {F : Type*} [Field F]
    (h j : F) :
    (relationFiber j).derivative.eval h =
      4 * h ^ 3 + 108 * h ^ 2 + 540 * h + 756 - j := by
  simp [relationFiber, Polynomial.derivative_add,
    Polynomial.derivative_mul, Polynomial.derivative_pow]
  ring

theorem zero_fiber_factorization {R : Type*} [CommRing R] :
    relationFiber (0 : R) =
      (X + C (3 : R)) ^ 3 * (X + C (27 : R)) := by
  simp [relationFiber, map_ofNat]
  ring

theorem branch_fiber_factorization {R : Type*} [CommRing R] :
    relationFiber (1728 : R) =
      (X ^ 2 + C (18 : R) * X - C (27 : R)) ^ 2 := by
  simp [relationFiber, map_ofNat]
  ring

/-- A multiple root of the level-three eta fiber can occur only over
`j=0` or `j=1728`, provided the characteristic is not three. -/
theorem multiple_root_branch_value {F : Type*} [Field F]
    (h j : F) (three : (3 : F) ≠ 0)
    (root : (relationFiber j).eval h = 0)
    (multiple : (relationFiber j).derivative.eval h = 0) :
    j = 0 ∨ j = 1728 := by
  have relation : etaRelation h j = 0 := by
    rwa [relation_fiber_eval] at root
  have derivative :
      4 * h ^ 3 + 108 * h ^ 2 + 540 * h + 756 - j = 0 := by
    rwa [relation_derivative_eval] at multiple
  have factorIdentity :
      etaRelation h j - h *
        (4 * h ^ 3 + 108 * h ^ 2 + 540 * h + 756 - j) =
        -3 * (h + 3) ^ 2 * (h ^ 2 + 18 * h - 27) := by
    unfold etaRelation
    ring
  have product : (3 : F) * (h + 3) ^ 2 *
      (h ^ 2 + 18 * h - 27) = 0 := by
    calc
      _ = -(etaRelation h j - h *
            (4 * h ^ 3 + 108 * h ^ 2 + 540 * h + 756 - j)) := by
              rw [factorIdentity]
              ring
      _ = 0 := by rw [relation, derivative]; ring
  rcases mul_eq_zero.mp product with first | quadratic
  · rcases mul_eq_zero.mp first with impossible | square
    · exact (three impossible).elim
    · left
      have plus : h + 3 = 0 :=
        (pow_eq_zero_iff (by decide : (2 : Nat) ≠ 0)).mp square
      have point : h = -3 := add_eq_zero_iff_eq_neg.mp plus
      have etaAt : etaRelation h j = (3 : F) * j := by
        rw [point]
        unfold etaRelation
        ring
      rw [etaAt] at relation
      exact (mul_eq_zero.mp relation).resolve_left three
  · right
    have branchIdentity :
        (4 * h ^ 3 + 108 * h ^ 2 + 540 * h + 756 - j) -
          (4 * h + 36) * (h ^ 2 + 18 * h - 27) = 1728 - j := by
      ring
    have difference : (1728 : F) - j = 0 := by
      calc
        _ = (4 * h ^ 3 + 108 * h ^ 2 + 540 * h + 756 - j) -
              (4 * h + 36) * (h ^ 2 + 18 * h - 27) := by
                rw [branchIdentity]
        _ = 0 := by rw [derivative, quadratic]; ring
    exact (sub_eq_zero.mp difference).symm

end Cryptopals.SEAThreeEtaBranch
