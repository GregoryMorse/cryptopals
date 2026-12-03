import DuplicateSignatureDomain61

set_option autoImplicit false
set_option Elab.async false

/-! One checked conjunction of the concrete ECDSA duplicate-domain
result: signing equation, admissible subgroup domain, changed key
points, and unchanged verification coordinate. -/
namespace Cryptopals.GeneratedKeySelection61ECDSAResult

open ConcreteCurve ConcreteDuplicateECDSA61
open ConcreteDuplicateECDSA61Arithmetic

theorem concrete_ecdsa_result :
    (order.Prime ∧ 0 < r ∧ r < order ∧ 0 < s ∧ s < order ∧
      0 < chosen ∧ chosen < order ∧
      addOrderOf forgedBase = order ∧ addOrderOf forgedPublic = order) ∧
    forgedBase ≠ challenge60BasePoint ∧
    forgedPublic ≠ originalPublic ∧
    (u₁ • forgedBase + u₂ • forgedPublic = noncePoint ∧
      106562880298193415723938295415884019181 % order = r) ∧
    s * nonce % order = (hash + secret * r) % order := by
  exact ⟨DuplicateSignatureDomain61.actual_signature_domain_admissible,
    forged_base_differs, forged_public_differs,
    duplicated_signature_has_same_x, signature_equation⟩

end Cryptopals.GeneratedKeySelection61ECDSAResult
