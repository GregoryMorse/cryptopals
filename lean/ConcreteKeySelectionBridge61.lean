import ConcreteCyclicAction61
import KeySelectionCoordinate61

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.ConcreteKeySelectionBridge61

open ConcreteCurve ConcreteCyclicCoordinate61 ConcreteCyclicAction61
open KeySelectionGeometry61 KeySelectionChoice61

private instance : Fact challenge60Order.Prime :=
  ⟨by simpa [challenge60Order] using
    PrattOrder.prime_29246302889428143187362802287225875743⟩

theorem public_opposite_distinct (publicScalar : Scalar)
    (nonzero : publicScalar ≠ 0) :
    -publicScalar ≠ publicScalar := by
  intro same
  have twiceZero : publicScalar + publicScalar = 0 := by
    simpa [same] using (add_neg_cancel publicScalar)
  have productZero : (2 : Scalar) * publicScalar = 0 := by
    calc
      (2 : Scalar) * publicScalar = publicScalar + publicScalar := by ring
      _ = 0 := twiceZero
  have twoNonzero : (2 : Scalar) ≠ 0 := by decide
  exact (mul_ne_zero twoNonzero nonzero) productZero

/-- The actual curve x-coordinate of the chosen verification result matches
    the old one. All group operations here are transported through the
    certified prime-order base point, not a literal successful fixture. -/
theorem chosen_curve_x_matches
    (h r s publicScalar : Scalar)
    (rNonzero : r ≠ 0) (sNonzero : s ≠ 0)
    (pointNonzero :
      DuplicateSignatureECDSA.verificationPoint h r s
        (1 : Scalar) publicScalar ≠ 0)
    (publicNonzero : publicScalar ≠ 0) :
    let u : Scalar := h * s⁻¹
    let v : Scalar := r * s⁻¹
    let original := DuplicateSignatureECDSA.verificationPoint h r s
      (1 : Scalar) publicScalar
    let target := KeySelectionCases61.verificationPoint challenge60Order u original
    ∃ index,
      let chosen : Scalar := ((index + 1 : Nat) : Scalar)
      let newBase := selectedBase u v target chosen
      let newPublic := selectedPublic u v target chosen
      choose challenge60Order u v target (1 : Scalar) publicScalar = some index ∧
      index < 4 ∧
      Good u v target (1 : Scalar) publicScalar chosen ∧
      scalarPoint newBase ≠ scalarPoint (1 : Scalar) ∧
      scalarPoint newPublic ≠ scalarPoint publicScalar ∧
      ConcreteCurveX61.xCoordinate
        (u.val • scalarPoint newBase + v.val • scalarPoint newPublic) =
      ConcreteCurveX61.xCoordinate
        (u.val • scalarPoint (1 : Scalar) + v.val • scalarPoint publicScalar) := by
  let u : Scalar := h * s⁻¹
  let v : Scalar := r * s⁻¹
  let original := DuplicateSignatureECDSA.verificationPoint h r s
    (1 : Scalar) publicScalar
  let target := KeySelectionCases61.verificationPoint challenge60Order u original
  obtain ⟨index, found, bound, good, coordinateEqual⟩ :=
    KeySelectionCoordinate61.finite_choice_preserves_coordinate
      challenge60Order (by decide) curveCoordinate curveCoordinate_neg
      h r s (1 : Scalar) publicScalar rNonzero sNonzero
      pointNonzero (public_opposite_distinct publicScalar publicNonzero)
  let chosen : Scalar := ((index + 1 : Nat) : Scalar)
  let newBase := selectedBase u v target chosen
  let newPublic := selectedPublic u v target chosen
  have baseDifferent : scalarPoint newBase ≠ scalarPoint (1 : Scalar) := by
    intro same
    exact good.2.2.1 (scalarPoint_injective same)
  have publicDifferent : scalarPoint newPublic ≠ scalarPoint publicScalar := by
    intro same
    exact good.2.2.2 (scalarPoint_injective same)
  have mapped :
      ConcreteCurveX61.xCoordinate
        (u.val • scalarPoint newBase + v.val • scalarPoint newPublic) =
      ConcreteCurveX61.xCoordinate
        (u.val • scalarPoint (1 : Scalar) + v.val • scalarPoint publicScalar) := by
    change curveCoordinate (u • newBase + v • newPublic) =
      curveCoordinate (u • (1 : Scalar) + v • publicScalar) at coordinateEqual
    rw [curveCoordinate_linear, curveCoordinate_linear] at coordinateEqual
    exact coordinateEqual
  exact ⟨index, found, bound, good, baseDifferent, publicDifferent, mapped⟩

end Cryptopals.ConcreteKeySelectionBridge61
