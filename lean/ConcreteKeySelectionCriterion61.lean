import ConcreteKeySelectionPeriod61

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.ConcreteKeySelectionCriterion61

open ConcreteCurve ConcreteCyclicCoordinate61 ConcreteCyclicAction61
open KeySelectionGeometry61 KeySelectionChoice61

/-- The mathematical coordinate component of the verifier's acceptance
criterion, including the nonzero scalar checks. -/
def CoordinateCriterion (h r s base publicScalar : Scalar) : Prop :=
  r ≠ 0 ∧ s ≠ 0 ∧
    ∃ x : F,
      ConcreteCurveX61.xCoordinate
        ((h * s⁻¹).val • scalarPoint base +
          (r * s⁻¹).val • scalarPoint publicScalar) = some x ∧
      x.val % challenge60Order = r.val

theorem original_point_nonzero_of_criterion
    (h r s publicScalar : Scalar)
    (accepted : CoordinateCriterion h r s (1 : Scalar) publicScalar) :
    DuplicateSignatureECDSA.verificationPoint h r s
      (1 : Scalar) publicScalar ≠ 0 := by
  rcases accepted with ⟨_, _, x, coordinate, _⟩
  intro zero
  have mapped :
      curveCoordinate
        (DuplicateSignatureECDSA.verificationPoint h r s
          (1 : Scalar) publicScalar) = some x := by
    exact (curveCoordinate_linear (h * s⁻¹) (r * s⁻¹)
      (1 : Scalar) publicScalar).trans coordinate
  rw [zero] at mapped
  simp [curveCoordinate, scalarPoint_zero, ConcreteCurveX61.xCoordinate] at mapped

/-- A variable-input criterion is preserved by the complete four-choice
selector. Both selected curve points retain the certified prime order. -/
theorem chosen_curve_preserves_criterion
    (h r s publicScalar : Scalar)
    (publicNonzero : publicScalar ≠ 0)
    (accepted : CoordinateCriterion h r s (1 : Scalar) publicScalar) :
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
      addOrderOf (scalarPoint newBase) = challenge60Order ∧
      addOrderOf (scalarPoint newPublic) = challenge60Order ∧
      scalarPoint newBase ≠ scalarPoint (1 : Scalar) ∧
      scalarPoint newPublic ≠ scalarPoint publicScalar ∧
      CoordinateCriterion h r s newBase newPublic := by
  let u : Scalar := h * s⁻¹
  let v : Scalar := r * s⁻¹
  let original := DuplicateSignatureECDSA.verificationPoint h r s
    (1 : Scalar) publicScalar
  let target := KeySelectionCases61.verificationPoint challenge60Order u original
  rcases accepted with ⟨rNonzero, sNonzero, x, oldCoordinate, residue⟩
  have oldAccepted : CoordinateCriterion h r s (1 : Scalar) publicScalar :=
    ⟨rNonzero, sNonzero, x, oldCoordinate, residue⟩
  obtain ⟨index, found, bound, good, baseOrder, publicOrder,
      baseDistinct, publicDistinct, equalCoordinate⟩ :=
    ConcreteKeySelectionPeriod61.chosen_curve_base_full_order
      h r s publicScalar rNonzero sNonzero
      (original_point_nonzero_of_criterion h r s publicScalar oldAccepted)
      publicNonzero
  have newAccepted : CoordinateCriterion h r s
      (selectedBase u v target ((index + 1 : Nat) : Scalar))
      (selectedPublic u v target ((index + 1 : Nat) : Scalar)) :=
    ⟨rNonzero, sNonzero, x, equalCoordinate.trans oldCoordinate, residue⟩
  exact ⟨index, found, bound, good, baseOrder, publicOrder,
    baseDistinct, publicDistinct, newAccepted⟩

end Cryptopals.ConcreteKeySelectionCriterion61
