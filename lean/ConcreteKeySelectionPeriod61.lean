import ConcreteKeySelectionBridge61

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.ConcreteKeySelectionPeriod61

open ConcreteCurve ConcreteCyclicCoordinate61 ConcreteCyclicAction61
open KeySelectionGeometry61 KeySelectionChoice61

private instance : Fact challenge60Order.Prime :=
  ⟨by simpa [challenge60Order] using
    PrattOrder.prime_29246302889428143187362802287225875743⟩

/-- Every nonzero scalar multiple of the certified prime-order base point
again has the full order, rather than merely being a nonidentity point. -/
theorem scalar_point_exact_order (scalar : Scalar) (nonzero : scalar ≠ 0) :
    addOrderOf (scalarPoint scalar) = challenge60Order := by
  have pointNonzero : scalarPoint scalar ≠ 0 := by
    intro pointZero
    apply nonzero
    apply scalarPoint_injective
    simpa only [scalarPoint_zero] using pointZero
  have basePeriod : challenge60Order • challenge60BasePoint = 0 := by
    rw [← challenge60_base_exact_order]
    exact addOrderOf_nsmul_eq_zero challenge60BasePoint
  have pointPeriod : challenge60Order • scalarPoint scalar = 0 := by
    calc
      challenge60Order • scalarPoint scalar =
          (challenge60Order * scalar.val) • challenge60BasePoint := by
            simp only [scalarPoint, smul_smul]
      _ = scalar.val • (challenge60Order • challenge60BasePoint) := by
            rw [Nat.mul_comm, smul_smul]
      _ = 0 := by simp [basePeriod]
  exact addOrderOf_eq_prime pointPeriod pointNonzero

/-- The complete four-choice selector preserves the actual curve coordinate
and returns a new curve base with the certified full prime order, including
the zero-message-coefficient branch. -/
theorem chosen_curve_base_full_order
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
      addOrderOf (scalarPoint newBase) = challenge60Order ∧
      addOrderOf (scalarPoint newPublic) = challenge60Order ∧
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
  obtain ⟨index, found, bound, good, baseDistinct, publicDistinct, mapped⟩ :=
    ConcreteKeySelectionBridge61.chosen_curve_x_matches h r s publicScalar
      rNonzero sNonzero pointNonzero publicNonzero
  have originalNonzero : original ≠ 0 := pointNonzero
  have targetNonzero : target ≠ 0 := by
    by_cases zero : u = 0
    · simpa [target, KeySelectionCases61.verificationPoint, zero] using originalNonzero
    · simpa [target, KeySelectionCases61.verificationPoint, zero] using originalNonzero
  have baseNonzero :
      selectedBase u v target ((index + 1 : Nat) : Scalar) ≠ 0 :=
    selected_base_nonzero u v ((index + 1 : Nat) : Scalar)
      target good.2.1 targetNonzero
  have publicPointNonzero :
      selectedPublic u v target ((index + 1 : Nat) : Scalar) ≠ 0 := by
    change ((index + 1 : Nat) : Scalar) *
      selectedBase u v target ((index + 1 : Nat) : Scalar) ≠ 0
    exact mul_ne_zero good.1 baseNonzero
  exact ⟨index, found, bound, good,
    scalar_point_exact_order _ baseNonzero,
    scalar_point_exact_order _ publicPointNonzero,
    baseDistinct, publicDistinct, mapped⟩

end Cryptopals.ConcreteKeySelectionPeriod61
