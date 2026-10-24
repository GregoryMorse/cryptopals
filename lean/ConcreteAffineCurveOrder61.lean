import ConcreteDuplicateECDSA61

set_option autoImplicit false

/-! Exact orders in the actual curve group, without assuming that the whole
cofactor-bearing curve group is a module over the prime scalar field. -/
namespace Cryptopals.ConcreteAffineCurveOrder61

open ConcreteCurve ConcreteDuplicateECDSA61Arithmetic

theorem verification_point_exact_order :
    addOrderOf ConcreteDuplicateECDSA61.verificationPoint = order := by
  rw [ConcreteDuplicateECDSA61.original_verification_point]
  change addOrderOf (nonce • challenge60BasePoint) = order
  have baseOrder : addOrderOf challenge60BasePoint = order := challenge60_base_exact_order
  have coprime : (addOrderOf challenge60BasePoint).Coprime nonce := by
    rw [baseOrder]
    decide +kernel
  rw [coprime.addOrderOf_nsmul, baseOrder]

theorem selected_generator_exact_order :
    addOrderOf ConcreteDuplicateECDSA61.forgedBase = order := by
  rw [ConcreteDuplicateECDSA61.forged_base_scalar]
  change addOrderOf (forgedScalar • challenge60BasePoint) = order
  have baseOrder : addOrderOf challenge60BasePoint = order := challenge60_base_exact_order
  have coprime : (addOrderOf challenge60BasePoint).Coprime forgedScalar := by
    rw [baseOrder]
    decide +kernel
  rw [coprime.addOrderOf_nsmul, baseOrder]

theorem selected_public_point_exact_order :
    addOrderOf ConcreteDuplicateECDSA61.forgedPublic = order := by
  rw [ConcreteDuplicateECDSA61.forged_public_scalar]
  change addOrderOf (forgedPublicScalar • challenge60BasePoint) = order
  have baseOrder : addOrderOf challenge60BasePoint = order := challenge60_base_exact_order
  have coprime : (addOrderOf challenge60BasePoint).Coprime forgedPublicScalar := by
    rw [baseOrder]
    decide +kernel
  rw [coprime.addOrderOf_nsmul, baseOrder]

end Cryptopals.ConcreteAffineCurveOrder61
