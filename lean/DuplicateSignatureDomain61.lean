import ConcreteDuplicateECDSA61

set_option autoImplicit false

/-! The changed-domain verification identity is not itself a point-order
certificate. Complete its actual group-domain obligations using exact scalar
orders, without recomputing any elliptic-curve multiplication. -/
namespace Cryptopals.DuplicateSignatureDomain61

open ConcreteDuplicateECDSA61 ConcreteDuplicateECDSA61Arithmetic ConcreteCurve

theorem unit_multiple_exact_order {A : Type*} [AddCommGroup A]
    (point : A) (period scalar : Nat) (exactOrder : addOrderOf point = period)
    (coprime : period.Coprime scalar) : addOrderOf (scalar • point) = period := by
  have unit : (addOrderOf point).Coprime scalar := by
    simpa only [exactOrder] using coprime
  simpa only [exactOrder] using unit.addOrderOf_nsmul

theorem forged_base_exact_order : addOrderOf forgedBase = order := by
  rw [ConcreteDuplicateECDSA61.forged_base_scalar]
  change addOrderOf (forgedScalar • challenge60BasePoint) = order
  exact unit_multiple_exact_order _ order forgedScalar
    challenge60_base_exact_order (by decide +kernel)

theorem forged_public_exact_order : addOrderOf forgedPublic = order := by
  rw [ConcreteDuplicateECDSA61.forged_public_scalar]
  change addOrderOf (forgedPublicScalar • challenge60BasePoint) = order
  exact unit_multiple_exact_order _ order forgedPublicScalar
    challenge60_base_exact_order (by decide +kernel)

theorem original_public_exact_order : addOrderOf originalPublic = order := by
  change addOrderOf (secret • challenge60BasePoint) = order
  exact unit_multiple_exact_order _ order secret
    challenge60_base_exact_order (by decide +kernel)

theorem verification_point_exact_order : addOrderOf verificationPoint = order := by
  rw [original_verification_point]
  change addOrderOf (nonce • challenge60BasePoint) = order
  exact unit_multiple_exact_order _ order nonce
    challenge60_base_exact_order (by decide +kernel)

theorem forged_base_nonzero : forgedBase ≠ 0 := by
  intro zero
  have exactOrder := forged_base_exact_order
  rw [zero, addOrderOf_zero] at exactOrder
  norm_num [order] at exactOrder

theorem forged_public_nonzero : forgedPublic ≠ 0 := by
  intro zero
  have exactOrder := forged_public_exact_order
  rw [zero, addOrderOf_zero] at exactOrder
  norm_num [order] at exactOrder

theorem actual_signature_domain_admissible :
    order.Prime ∧ 0 < r ∧ r < order ∧ 0 < s ∧ s < order ∧
      0 < chosen ∧ chosen < order ∧
      addOrderOf forgedBase = order ∧ addOrderOf forgedPublic = order := by
  refine ⟨PrattOrder.prime_29246302889428143187362802287225875743,
    ?_, ?_, ?_, ?_, ?_, ?_, forged_base_exact_order, forged_public_exact_order⟩
  all_goals decide

end Cryptopals.DuplicateSignatureDomain61
