import P256CurveCardinality
import P256ScalarPublicGroup

set_option autoImplicit false

/-! Public scalar composition on the actual standard curve. Its order
and every point's annihilator are now conclusions, not caller premises.
Reached raw validity checks remain explicit for the historical program. -/
namespace Cryptopals.P256PublicConcrete

open P256CurveParameters P256ScalarGroupPrimitives
open P256PointAlgebra (Point)

theorem table_good_order (point : curve.Point) : P256TableGroupStep.GoodOrder point := by
  by_cases zero : point = 0
  · exact Or.inl zero
  · exact Or.inr (Or.inr ((P256CurveCardinality.nonzero_exact_order point zero).symm ▸ (by decide : 14 < order)))

theorem public_group (input : Point Nat) (point : curve.Point)
    (within : P256TableRaw.IntegerBound input) (bytes : List (Fin 256))
    (checked : P256ScalarGroupComplete.check input
      (P256CarryLimb.unpack (P256ScalarByteReduction.reduceBytes order bytes 0)) = true)
    (represents : Rep (coefficient : Field) input point) :
    ∃ output, P256ScalarPublicGroup.run input order bytes = some output ∧
      P256TableRaw.IntegerBound output ∧
      Rep (coefficient : Field) output ((P256ScalarByteReduction.value bytes 0 : Int) • point) :=
  P256ScalarPublicGroup.complete_public_group (coefficient : Field) input point within order
    order_width.1 order_width.2 bytes (P256CurveCardinality.every_point_period point) checked represents

end Cryptopals.P256PublicConcrete
