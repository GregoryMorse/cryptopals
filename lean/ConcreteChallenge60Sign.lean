import ConcreteChallenge60Base
import Solution8_60
import ConcreteCurvePointCount
import MontgomeryLadder
import StepanovPremises
import Mathlib.AlgebraicGeometry.EllipticCurve.VariableChange

/-! Equal elliptic x-coordinates determine exactly the two scalar signs in
    the published prime-order base subgroup. The twist transcript resolves
    that remaining sign for the literal Challenge 60 secret. -/
namespace Cryptopals.ConcreteChallenge60Sign

open Cryptopals.ConcreteCurve Cryptopals.MontgomeryTwist

private def baseOrder : Nat :=
  29246302889428143187362802287225875743

private def attackModulus : Nat :=
  37220200115549684379403037

/-- The exact admissible Weierstrass change of variables behind the host's
    `u ↦ u + 178` conversion. Its inverse sends short x to Montgomery u. -/
def montgomeryToShort : WeierstrassCurve.VariableChange F :=
  ⟨1, -178, 0, 0⟩

theorem published_curve_change :
    montgomeryToShort • Cryptopals.MontgomeryLadder.curve (534 : F) =
      curve (11279326 : F) := by
  ext <;> norm_num [montgomeryToShort,
    Cryptopals.MontgomeryLadder.curve, Cryptopals.ConcreteCurve.curve,
    WeierstrassCurve.variableChange_def]

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem published_montgomery_elliptic :
    (Cryptopals.MontgomeryLadder.curve (534 : F)).IsElliptic := by
  constructor
  apply isUnit_iff_ne_zero.mpr
  decide +kernel

/-- The published Montgomery u-coordinate becomes the short-Weierstrass
    x-coordinate after the exact shift used by Python and C#. -/
theorem published_coordinate_shift (u : F) :
    (u + 178) ^ 3 - 95051 * (u + 178) + 11279326 =
      Cryptopals.MontgomeryLadder.rhs 534 u := by
  unfold Cryptopals.MontgomeryLadder.rhs
  ring

theorem published_equation_shift (u y : F) :
    (Cryptopals.MontgomeryLadder.curve (534 : F)).Equation u y ↔
      (curve (11279326 : F)).Equation (u + 178) y := by
  rw [Cryptopals.MontgomeryLadder.curve_equation_iff,
    Cryptopals.ConcreteCurvePointCount.curve_equation_iff]
  have polynomialValue :
      (Cryptopals.ConcreteCurvePointCount.shortPolynomial (11279326 : F)).eval
        (u + 178) = (u + 178) ^ 3 - 95051 * (u + 178) + 11279326 := by
    simp [Cryptopals.ConcreteCurvePointCount.shortPolynomial]
  rw [polynomialValue, published_coordinate_shift]

/-- The shift carries actual nonsingular points in both directions, rather
    than merely matching the two defining cubic polynomials. -/
theorem published_nonsingular_shift (u y : F) :
    (Cryptopals.MontgomeryLadder.curve (534 : F)).Nonsingular u y ↔
      (curve (11279326 : F)).Nonsingular (u + 178) y := by
  let : (Cryptopals.MontgomeryLadder.curve (534 : F)).IsElliptic :=
    published_montgomery_elliptic
  rw [← (Cryptopals.MontgomeryLadder.curve (534 : F)).equation_iff_nonsingular,
    ← (curve (11279326 : F)).equation_iff_nonsingular]
  exact published_equation_shift u y

/-- The concrete shift on point values, including the identity. -/
def pointShift :
    (Cryptopals.MontgomeryLadder.curve (534 : F)).Point →
      (curve (11279326 : F)).Point
  | .zero => .zero
  | .some u y proof =>
      .some (u + 178) y ((published_nonsingular_shift u y).mp proof)

def pointUnshift :
    (curve (11279326 : F)).Point →
      (Cryptopals.MontgomeryLadder.curve (534 : F)).Point
  | .zero => .zero
  | .some x y proof =>
      .some (x - 178) y (by
        apply (published_nonsingular_shift (x - 178) y).mpr
        simpa only [sub_add_cancel] using proof)

def pointShiftEquiv :
    (Cryptopals.MontgomeryLadder.curve (534 : F)).Point ≃
      (curve (11279326 : F)).Point where
  toFun := pointShift
  invFun := pointUnshift
  left_inv := by
    intro P
    cases P with
    | zero => rfl
    | some u y proof =>
        simp [pointShift, pointUnshift]
  right_inv := by
    intro P
    cases P with
    | zero => rfl
    | some x y proof =>
        simp [pointShift, pointUnshift]

/-- Chord and tangent slopes agree under the coordinate translation. -/
theorem published_slope_shift (u₁ u₂ y₁ y₂ : F) :
    (Cryptopals.MontgomeryLadder.curve (534 : F)).slope u₁ u₂ y₁ y₂ =
      (curve (11279326 : F)).slope (u₁ + 178) (u₂ + 178) y₁ y₂ := by
  by_cases sameX : u₁ = u₂
  · by_cases opposite : y₁ = -y₂
    · simp [WeierstrassCurve.Affine.slope, sameX, opposite,
        WeierstrassCurve.Affine.negY, Cryptopals.MontgomeryLadder.curve,
        Cryptopals.ConcreteCurve.curve]
    · simp [WeierstrassCurve.Affine.slope, sameX, opposite,
        WeierstrassCurve.Affine.negY, Cryptopals.MontgomeryLadder.curve,
        Cryptopals.ConcreteCurve.curve]
      ring
  · have shiftedDistinct : u₁ + 178 ≠ u₂ + 178 := by
      intro h
      exact sameX (add_right_cancel h)
    simp [WeierstrassCurve.Affine.slope, sameX, shiftedDistinct]

theorem published_addX_shift (u₁ u₂ slope : F) :
    (curve (11279326 : F)).addX (u₁ + 178) (u₂ + 178) slope =
      (Cryptopals.MontgomeryLadder.curve (534 : F)).addX u₁ u₂ slope + 178 := by
  simp [WeierstrassCurve.Affine.addX, Cryptopals.MontgomeryLadder.curve,
    Cryptopals.ConcreteCurve.curve]
  ring

theorem published_addY_shift (u₁ u₂ y₁ slope : F) :
    (curve (11279326 : F)).addY (u₁ + 178) (u₂ + 178) y₁ slope =
      (Cryptopals.MontgomeryLadder.curve (534 : F)).addY u₁ u₂ y₁ slope := by
  simp [WeierstrassCurve.Affine.addY, WeierstrassCurve.Affine.negAddY,
    WeierstrassCurve.Affine.negY, WeierstrassCurve.Affine.addX,
    Cryptopals.MontgomeryLadder.curve, Cryptopals.ConcreteCurve.curve]
  ring_nf
  tauto

/-- The admissible translation respects the concrete affine group law,
    including vertical chords and the identity. -/
theorem pointShift_add
    (P Q : (Cryptopals.MontgomeryLadder.curve (534 : F)).Point) :
    pointShift (P + Q) = pointShift P + pointShift Q := by
  cases P with
  | zero => cases Q <;> rfl
  | some u₁ y₁ h₁ =>
    cases Q with
    | zero => rfl
    | some u₂ y₂ h₂ =>
      simp only [pointShift]
      have opposite_iff :
          (u₁ = u₂ ∧ y₁ =
            (Cryptopals.MontgomeryLadder.curve (534 : F)).negY u₂ y₂) ↔
          (u₁ + 178 = u₂ + 178 ∧ y₁ =
            (curve (11279326 : F)).negY (u₂ + 178) y₂) := by
        simp [WeierstrassCurve.Affine.negY,
          Cryptopals.MontgomeryLadder.curve, Cryptopals.ConcreteCurve.curve]
      by_cases opposite : u₁ = u₂ ∧ y₁ =
          (Cryptopals.MontgomeryLadder.curve (534 : F)).negY u₂ y₂
      · have shifted := opposite_iff.mp opposite
        rw [WeierstrassCurve.Affine.Point.add_of_Y_eq opposite.1 opposite.2,
          WeierstrassCurve.Affine.Point.add_of_Y_eq shifted.1 shifted.2]
        rfl
      · have shifted : ¬(u₁ + 178 = u₂ + 178 ∧ y₁ =
            (curve (11279326 : F)).negY (u₂ + 178) y₂) := by
          exact fun h => opposite (opposite_iff.mpr h)
        rw [WeierstrassCurve.Affine.Point.add_some opposite,
          WeierstrassCurve.Affine.Point.add_some shifted]
        simp only [WeierstrassCurve.Affine.Point.some.injEq]
        constructor
        · rw [← published_slope_shift u₁ u₂ y₁ y₂]
          exact (published_addX_shift u₁ u₂
            ((Cryptopals.MontgomeryLadder.curve (534 : F)).slope u₁ u₂ y₁ y₂)).symm
        · rw [← published_slope_shift u₁ u₂ y₁ y₂]
          exact (published_addY_shift u₁ u₂ y₁
            ((Cryptopals.MontgomeryLadder.curve (534 : F)).slope u₁ u₂ y₁ y₂)).symm

/-- Group-level version of the published Montgomery-to-short translation. -/
def pointShiftAddEquiv :
    (Cryptopals.MontgomeryLadder.curve (534 : F)).Point ≃+
      (curve (11279326 : F)).Point where
  toEquiv := pointShiftEquiv
  map_add' := pointShift_add

def montgomeryAttackBase :
    (Cryptopals.MontgomeryLadder.curve (534 : F)).Point :=
  pointShiftAddEquiv.symm challenge60BasePoint

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def publishedMontgomeryBase :
    (Cryptopals.MontgomeryLadder.curve (534 : F)).Point := by
  let : (Cryptopals.MontgomeryLadder.curve (534 : F)).IsElliptic :=
    published_montgomery_elliptic
  exact .some 4 85518893674295321206118380980485522083
    ((Cryptopals.MontgomeryLadder.curve (534 : F)).equation_iff_nonsingular.mp
      (((Cryptopals.MontgomeryLadder.curve (534 : F)).equation_iff 4
        85518893674295321206118380980485522083).mpr (by decide +kernel)))

theorem publishedMontgomeryBase_shift :
    pointShift publishedMontgomeryBase = challenge60BasePoint := by
  simp [pointShift, publishedMontgomeryBase, challenge60BasePoint]
  norm_num

theorem montgomeryAttackBase_eq_published :
    montgomeryAttackBase = publishedMontgomeryBase := by
  apply pointShiftAddEquiv.injective
  calc
    pointShiftAddEquiv montgomeryAttackBase = challenge60BasePoint := by
      simp [montgomeryAttackBase]
    _ = pointShiftAddEquiv publishedMontgomeryBase :=
      publishedMontgomeryBase_shift.symm

theorem montgomeryAttackBase_exact_order :
    addOrderOf montgomeryAttackBase = challenge60Order := by
  have forward : addOrderOf challenge60BasePoint ∣
      addOrderOf montgomeryAttackBase := by
    simp [montgomeryAttackBase]
  have backward : addOrderOf montgomeryAttackBase ∣
      addOrderOf challenge60BasePoint := by
    exact addOrderOf_map_dvd pointShiftAddEquiv.symm.toAddMonoidHom challenge60BasePoint
  exact (Nat.dvd_antisymm backward forward).trans challenge60_base_exact_order

theorem publishedMontgomeryBase_exact_order :
    addOrderOf publishedMontgomeryBase = challenge60Order := by
  rw [← montgomeryAttackBase_eq_published]
  exact montgomeryAttackBase_exact_order

theorem publishedMontgomeryBase_groupX :
    Cryptopals.MontgomeryLadder.groupX (534 : F) publishedMontgomeryBase =
      some 4 := by
  rfl

/-- Every native Montgomery group x-coordinate becomes its corresponding
    short-curve x-coordinate by the same shift, including infinity. -/
theorem pointShift_xRep (P :
    (Cryptopals.MontgomeryLadder.curve (534 : F)).Point) :
    (pointShift P).xRep =
      ![P.xRep 0 + 178 * P.xRep 1, P.xRep 1] := by
  cases P with
  | zero =>
      ext i
      fin_cases i <;>
        norm_num [pointShift, WeierstrassCurve.Affine.Point.xRep]
  | some u y proof =>
      simp [pointShift, WeierstrassCurve.Affine.Point.xRep_some]

theorem published_scalar_point_shift (n : Nat) :
    pointShift (n • publishedMontgomeryBase) =
      n • challenge60BasePoint := by
  change pointShiftAddEquiv (n • publishedMontgomeryBase) =
    n • challenge60BasePoint
  rw [map_nsmul]
  change n • pointShift publishedMontgomeryBase = n • challenge60BasePoint
  rw [publishedMontgomeryBase_shift]

theorem published_scalar_x_shift (n : Nat) :
    (n • challenge60BasePoint).xRep =
      ![(n • publishedMontgomeryBase).xRep 0 +
          178 * (n • publishedMontgomeryBase).xRep 1,
        (n • publishedMontgomeryBase).xRep 1] := by
  rw [← published_scalar_point_shift n, pointShift_xRep]

/-- The exact exponent in both host implementations decodes every projective
    pair, including infinity, as the finite-field model predicts. -/
theorem published_host_projective_decoder (coords : F × F) :
    coords.1 * coords.2 ^
      (233970423115425145524320034830162017933 - 2) =
      (Cryptopals.MontgomeryLadder.projectiveX coords).getD 0 := by
  have cardLarge : 2 < Fintype.card F := by
    rw [Cryptopals.StepanovPremises.field_card]
    decide
  have host := Cryptopals.MontgomeryLadder.hostProjectiveX_correct
    cardLarge coords
  have decoded :
      coords.1 * coords.2 ^ (Fintype.card F - 2) =
        (Cryptopals.MontgomeryLadder.projectiveX coords).getD 0 := by
    simpa only [Cryptopals.MontgomeryLadder.hostProjectiveX] using host
  rw [Cryptopals.StepanovPremises.field_card] at decoded
  exact decoded

theorem same_xRep_has_base_sign (secret candidate : Nat)
    (secretPositive : 0 < secret) (secretWithin : secret < baseOrder)
    (candidateWithin : candidate < baseOrder)
    (sameX : (candidate • challenge60BasePoint).xRep =
      (secret • challenge60BasePoint).xRep) :
    sameSignClass baseOrder secret candidate := by
  have order : addOrderOf challenge60BasePoint = baseOrder := by
    simpa [baseOrder, challenge60Order] using challenge60_base_exact_order
  have injective : Set.InjOn (fun n : Nat => n • challenge60BasePoint)
      (Set.Iio baseOrder) := by
    simpa [order] using
      (nsmul_injOn_Iio_addOrderOf (x := challenge60BasePoint))
  rcases WeierstrassCurve.Affine.Point.eq_or_eq_neg_of_xRep_eq_xRep
    sameX with same | opposite
  · exact Or.inl (injective candidateWithin secretWithin same)
  · have split : secret + (baseOrder - secret) = baseOrder := by omega
    have period : baseOrder • challenge60BasePoint = 0 := by
      simpa [baseOrder, challenge60Order] using challenge60_base_period
    have sumZero :
        secret • challenge60BasePoint +
          (baseOrder - secret) • challenge60BasePoint = 0 := by
      rw [← add_nsmul, split]
      exact period
    have negated :
        (baseOrder - secret) • challenge60BasePoint =
          -(secret • challenge60BasePoint) := by
      apply eq_neg_of_add_eq_zero_left
      simpa [add_comm] using sumZero
    have differenceWithin : baseOrder - secret < baseOrder := by omega
    exact Or.inr (injective candidateWithin differenceWithin
      (opposite.trans negated.symm))

/-- A matching base-curve x coordinate plus the correctly classified twist
    transcript uniquely identifies the published secret. -/
theorem published_xRep_and_twist_identify (candidate : Nat)
    (candidateWithin : candidate < baseOrder)
    (sameX : (candidate • challenge60BasePoint).xRep =
      (21483256643308447154063720556140949517 •
        challenge60BasePoint).xRep)
    (twistClass : sameSignClassMod attackModulus
      21483256643308447154063720556140949517 candidate) :
    candidate = 21483256643308447154063720556140949517 := by
  have secretPositive : 0 < 21483256643308447154063720556140949517 := by
    decide
  have secretWithin :
      21483256643308447154063720556140949517 < baseOrder := by decide
  have baseClass := same_xRep_has_base_sign
    21483256643308447154063720556140949517 candidate
    secretPositive secretWithin candidateWithin sameX
  exact published_twist_resolves_base_sign candidate
    (by simpa [baseOrder] using baseClass)
    (by simpa [attackModulus] using twistClass)

end Cryptopals.ConcreteChallenge60Sign
