import ConcreteKeySelectionCriterion61
import KeySelectionEuclid61

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.ConcreteKeySelectionEuclidJoin61

open ConcreteCurve ConcreteCyclicCoordinate61 ConcreteCyclicAction61
open KeySelectionGeometry61 KeySelectionChoice61

private instance : Fact challenge60Order.Prime :=
  ⟨by simpa [challenge60Order] using
    PrattOrder.prime_29246302889428143187362802287225875743⟩

/-- One variable-input mathematical result joins the actual curve coordinate
criterion, exact subgroup orders, the four-entry selector and the checked
manual extended-Euclid coefficient inverse. -/
theorem selected_curve_manual_euclid
    (h r s publicScalar : Scalar)
    (publicNonzero : publicScalar ≠ 0)
    (accepted : ConcreteKeySelectionCriterion61.CoordinateCriterion
      h r s (1 : Scalar) publicScalar) :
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
      KeySelectionEuclid61.manualSelectedBase challenge60Order u v chosen target =
        some newBase ∧
      KeySelectionEuclid61.manualSelectedPublic challenge60Order u v chosen target =
        some newPublic ∧
      u • newBase + v • newPublic = target ∧
      addOrderOf (scalarPoint newBase) = challenge60Order ∧
      addOrderOf (scalarPoint newPublic) = challenge60Order ∧
      scalarPoint newBase ≠ scalarPoint (1 : Scalar) ∧
      scalarPoint newPublic ≠ scalarPoint publicScalar ∧
      ConcreteKeySelectionCriterion61.CoordinateCriterion
        h r s newBase newPublic := by
  let u : Scalar := h * s⁻¹
  let v : Scalar := r * s⁻¹
  let original := DuplicateSignatureECDSA.verificationPoint h r s
    (1 : Scalar) publicScalar
  let target := KeySelectionCases61.verificationPoint challenge60Order u original
  obtain ⟨index, found, bound, good, baseOrder, publicOrder,
      baseDistinct, publicDistinct, acceptedNew⟩ :=
    ConcreteKeySelectionCriterion61.chosen_curve_preserves_criterion
      h r s publicScalar publicNonzero accepted
  let chosen : Scalar := ((index + 1 : Nat) : Scalar)
  have manualBase :=
    KeySelectionEuclid61.manual_selected_base_some
      challenge60Order u v chosen target good.2.1
  have manualPublic :=
    KeySelectionEuclid61.manual_selected_public_some
      challenge60Order u v chosen target good.2.1
  have equation := verification_recovers u v chosen target good.2.1
  exact ⟨index, found, bound, good, manualBase, manualPublic,
    equation, baseOrder, publicOrder, baseDistinct, publicDistinct, acceptedNew⟩

end Cryptopals.ConcreteKeySelectionEuclidJoin61
