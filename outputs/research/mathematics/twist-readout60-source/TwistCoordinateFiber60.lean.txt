import QuadraticTwistProjective

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistCoordinateFiber60
open QuadraticTwistCount QuadraticTwistLadder QuadraticTwistProjective

/-- Odd-period points cannot be nontrivial two-torsion. -/
theorem odd_period_self_neg {G : Type*} [AddCommGroup G] (period : Nat) (point : G)
    (odd : period % 2 = 1) (killed : period • point = 0) (same : point = -point) : point = 0 := by
  have twice : (2 : Nat) • point = 0 := by
    rw [two_nsmul]
    calc
      point + point = -point + point := congrArg (fun value => value + point) same
      _ = 0 := neg_add_cancel point
  have decomposition : period = 2 * (period / 2) + 1 := by omega
  have repeated : period • point = point := by
    rw [decomposition, add_nsmul, mul_nsmul, twice, nsmul_zero, one_nsmul, zero_add]
  exact repeated.symm.trans killed

variable {K : Type*} [Field K] (c d : K)
abbrev Point := (shortCurve (shortA c * d ^ 2) (shortB c * d ^ 3)).Point

/-- The actual reduced host encoding identifies finite u=0 with infinity. -/
def decoded (point : Point c d) : K := (groupU c d point).getD 0

theorem decoded_neg (point : Point c d) : decoded c d (-point) = decoded c d point := by
  exact congrArg (fun value => value.getD 0) (groupU_neg c d point)

theorem zero_coordinate_self_neg (point : Point c d) (unit : d ≠ 0)
    (zero : groupU c d point = some 0) : point = -point := by
  classical
  cases point with
  | zero => rfl
  | some x y valid =>
      have coordinate : x / d - c = 0 := by
        simpa only [groupU, shortGroupX, Option.map_some, Option.some.injEq] using zero
      have xValue : x = d * c := by
        have divided : x / d = c := sub_eq_zero.mp coordinate
        have product := (div_eq_iff unit).mp divided
        simpa only [mul_comm] using product
      have square : y^2 = x^3 + (shortA c*d^2)*x + shortB c*d^3 := by
        have equation := valid.1
        rw [(shortCurve _ _).equation_iff] at equation
        simpa only [shortCurve, zero_mul, zero_add, add_zero] using equation
      have root : (d*c)^3 + (shortA c*d^2)*(d*c) + shortB c*d^3 = 0 := by
        unfold shortA shortB
        ring
      rw [xValue, root] at square
      have yZero : y = 0 := by
        by_contra nonzero
        exact (pow_ne_zero 2 nonzero) square
      subst y
      rw [WeierstrassCurve.Affine.Point.neg_some]
      simp [WeierstrassCurve.Affine.negY, shortCurve]
      rfl

variable [DecidableEq K]

theorem decoded_zero_iff (period : Nat) (point : Point c d) (unit : d ≠ 0)
    (odd : period % 2 = 1) (killed : period • point = 0) :
    decoded c d point = 0 ↔ point = 0 := by
  constructor
  · intro zero
    cases coordinate : groupU c d point with
    | none =>
        cases point with
        | zero => rfl
        | some x y valid => simp [groupU, shortGroupX] at coordinate
    | some value =>
        have valueZero : value = 0 := by simpa only [decoded, coordinate, Option.getD_some] using zero
        rw [valueZero] at coordinate
        exact odd_period_self_neg period point odd killed (zero_coordinate_self_neg c d point unit coordinate)
  · rintro rfl
    rfl

omit [DecidableEq K] in
theorem option_coordinate_eq_iff_sign (left right : Point c d) (unit : d ≠ 0) :
    groupU c d left = groupU c d right ↔ left = right ∨ left = -right := by
  classical
  constructor
  · intro same
    apply WeierstrassCurve.Affine.Point.eq_or_eq_neg_of_xRep_eq_xRep
    cases left with
    | zero =>
        cases right <;> simp_all [groupU, shortGroupX]
    | some x y valid =>
        cases right with
        | zero => simp [groupU, shortGroupX] at same
        | some otherX otherY otherValid =>
            have coordinates : x / d - c = otherX / d - c := by
              simpa only [groupU, shortGroupX, Option.map_some, Option.some.injEq] using same
            have divided : x / d = otherX / d := by linear_combination coordinates
            have product := (div_eq_div_iff unit unit).mp divided
            have equal : x = otherX := mul_right_cancel₀ unit product
            simp only [WeierstrassCurve.Affine.Point.xRep_some, equal]
  · rintro (rfl | rfl)
    · rfl
    · exact groupU_neg c d right

/-- On any odd-period subgroup the reduced host encoding has exactly the
two expected signs, despite its global zero/infinity identification. -/
theorem decoded_eq_iff_sign (period : Nat) (left right : Point c d) (unit : d ≠ 0)
    (odd : period % 2 = 1) (leftKilled : period • left = 0) (rightKilled : period • right = 0) :
    decoded c d left = decoded c d right ↔ left = right ∨ left = -right := by
  classical
  constructor
  · intro same
    by_cases zero : decoded c d left = 0
    · have leftZero := (decoded_zero_iff c d period left unit odd leftKilled).mp zero
      have rightZero := (decoded_zero_iff c d period right unit odd rightKilled).mp (same.symm.trans zero)
      exact Or.inl (leftZero.trans rightZero.symm)
    · apply (option_coordinate_eq_iff_sign c d left right unit).mp
      cases leftCoordinate : groupU c d left with
      | none => exact (zero (by simp only [decoded, leftCoordinate, Option.getD_none])).elim
      | some value =>
          cases rightCoordinate : groupU c d right with
          | none => exact (zero (by simpa only [decoded, rightCoordinate, Option.getD_none] using same)).elim
          | some other =>
              exact congrArg some (by simpa only [decoded, leftCoordinate, rightCoordinate, Option.getD_some] using same)
  · rintro (rfl | rfl)
    · rfl
    · exact decoded_neg c d right

end Cryptopals.TwistCoordinateFiber60
