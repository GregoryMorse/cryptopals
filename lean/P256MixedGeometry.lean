import P256MixedField
import P256AddGeometry

set_option autoImplicit false

/-! Exact geometric domain of the mixed arithmetic formula. The right
input is affine. Conditional choices are handled separately from this
formula; no missing equality or infinity repair is silently inserted. -/
namespace Cryptopals.P256MixedGeometry

open P256PointAlgebra P256DoubleGeometry

variable {F : Type*} [Field F]

def affineRight (right : Point F) : SchoofProjective.Point F := ⟨right.x, right.y, 1⟩

theorem field_formula (left right : Point F) :
    projective (P256MixedAlgebra.result (P256MixedAlgebra.calculate P256DoubleField.field left right)) =
      SchoofProjective.addDistinct (projective left) (affineRight right) := by
  apply SchoofProjective.Point.ext
  all_goals dsimp only [projective, affineRight, P256MixedAlgebra.result, P256MixedAlgebra.calculate,
    P256DoubleField.field, SchoofProjective.addDistinct, SchoofProjective.crossX, SchoofProjective.crossY]
  all_goals ring

def GroupDomain (left right : Point F) : Prop :=
  left.z ≠ 0 ∧ (right.x * left.z ^ 2 - left.x ≠ 0 ∨
    right.y * left.z ^ 3 - left.y ≠ 0 ∨ left.y = 0)

variable [DecidableEq F]

theorem exact_group_domain (a : F) (left right : Point F) (twoNonzero : (2 : F) ≠ 0) :
    SchoofProjective.affine (projective (P256MixedAlgebra.result
      (P256MixedAlgebra.calculate P256DoubleField.field left right))) =
      SchoofProjective.affine (SchoofProjective.addHost a (projective left) (affineRight right)) ↔
        GroupDomain left right := by
  rw [field_formula]
  simpa [P256AddGeometry.GroupDomain, GroupDomain, projective, affineRight,
    SchoofProjective.crossX, SchoofProjective.crossY] using
    P256AddGeometry.exact_group_domain a (projective left) (affineRight right) twoNonzero

theorem left_infinity_failure (a : F) (left right : Point F) (zero : left.z = 0) :
    SchoofProjective.affine (projective (P256MixedAlgebra.result
      (P256MixedAlgebra.calculate P256DoubleField.field left right))) ≠
      SchoofProjective.affine (SchoofProjective.addHost a (projective left) (affineRight right)) := by
  rw [field_formula]
  exact P256AddGeometry.left_infinity_failure a _ _ zero one_ne_zero

theorem complete_domain_group (a b : F) (left right : Point F)
    (P Q : (AffinePointArithmetic.curve a b).Point) (twoNonzero : (2 : F) ≠ 0)
    (domain : GroupDomain left right)
    (leftRep : JacobianGroupArithmetic.Represents a b (projective left) P)
    (rightRep : JacobianGroupArithmetic.Represents a b (affineRight right) Q) :
    JacobianGroupArithmetic.Represents a b (projective (P256MixedAlgebra.result
      (P256MixedAlgebra.calculate P256DoubleField.field left right))) (P + Q) := by
  change SchoofProjective.affine _ = _
  rw [(exact_group_domain a left right twoNonzero).2 domain]
  exact JacobianGroupArithmetic.add_group a b _ _ P Q twoNonzero leftRep rightRep

variable [CharP F P256CarryFault.prime]

omit [DecidableEq F] in
theorem raw_formula (left right : Point Nat)
    (leftBound : left.x < P256CarryFault.limbModulus ∧ left.y < P256CarryFault.limbModulus ∧ left.z < P256CarryFault.limbModulus)
    (rightBound : right.x < P256CarryFault.limbModulus ∧ right.y < P256CarryFault.limbModulus ∧ right.z < P256CarryFault.limbModulus)
    (safe : P256MixedField.Safe left right) :
    projective (P256DoubleField.decoded (P256MixedAlgebra.result (P256MixedAlgebra.calculate P256RawPointOps.integers left right))) =
      SchoofProjective.addDistinct (projective (P256DoubleField.decoded (F := F) left))
        (affineRight (P256DoubleField.decoded right)) := by
  have related := P256MixedField.complete_field_output (F := F) left right leftBound rightBound safe
  have same : projective (P256DoubleField.decoded (F := F) (P256MixedAlgebra.result (P256MixedAlgebra.calculate P256RawPointOps.integers left right))) =
      projective (P256MixedAlgebra.result (P256MixedAlgebra.calculate P256DoubleField.field
        (P256DoubleField.decoded left) (P256DoubleField.decoded right))) :=
    SchoofProjective.Point.ext related.1 related.2.1 related.2.2
  exact same.trans (field_formula _ _)

end Cryptopals.P256MixedGeometry
