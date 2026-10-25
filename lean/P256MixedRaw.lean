import P256MixedAlgebra
import P256RawPointOps

set_option autoImplicit false

/-! Both complete literal-word and raw-integer routes have the same
eighteen values. Bounds are derived at every operation, including
noncanonical subtraction results and the overwritten frame temporaries. -/
namespace Cryptopals.P256MixedRaw

open P256PointAlgebra P256CarryLimb P256RawPointOps

theorem complete_trace (left right : Point Words)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z) :
    P256MixedAlgebra.TraceRel Related (P256MixedAlgebra.calculate words left right)
      (P256MixedAlgebra.calculate integers (packed left) (packed right)) :=
  P256MixedAlgebra.calculate_related Related words integers primitive_relation left right (packed left) (packed right)
    (input_related left leftBound) (input_related right rightBound)

theorem complete_output (left right : Point Words)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z) :
    PointRel Related (P256MixedAlgebra.result (P256MixedAlgebra.calculate words left right))
      (P256MixedAlgebra.result (P256MixedAlgebra.calculate integers (packed left) (packed right))) :=
  P256MixedAlgebra.result_related Related _ _ (complete_trace left right leftBound rightBound)

theorem every_raw_value_bounded (left right : Point Nat)
    (leftBound : left.x < P256CarryFault.limbModulus ∧ left.y < P256CarryFault.limbModulus ∧ left.z < P256CarryFault.limbModulus)
    (rightBound : right.x < P256CarryFault.limbModulus ∧ right.y < P256CarryFault.limbModulus ∧ right.z < P256CarryFault.limbModulus) :
    P256MixedAlgebra.TraceRel (fun a b : Nat => a = b ∧ a < P256CarryFault.limbModulus)
      (P256MixedAlgebra.calculate integers left right) (P256MixedAlgebra.calculate integers left right) :=
  P256MixedAlgebra.calculate_related _ integers integers integer_primitive_bounds left right left right
    ⟨⟨rfl, leftBound.1⟩, ⟨rfl, leftBound.2.1⟩, ⟨rfl, leftBound.2.2⟩⟩
    ⟨⟨rfl, rightBound.1⟩, ⟨rfl, rightBound.2.1⟩, ⟨rfl, rightBound.2.2⟩⟩

end Cryptopals.P256MixedRaw
