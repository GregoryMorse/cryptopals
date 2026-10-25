import P256DoubleField
import JacobianGroupArithmetic

set_option autoImplicit false

/-! The historical a=-3 field formula equals the existing Jacobian double,
including affine infinity/vertical-tangent behavior. The group conclusion
uses an actual curve point, not an assumed final-coordinate equation. -/
namespace Cryptopals.P256DoubleGeometry

open P256PointAlgebra

variable {F : Type*} [Field F]

def projective (point : Point F) : SchoofProjective.Point F := ⟨point.x, point.y, point.z⟩

theorem field_formula (input : Point F) (twoNonzero : (2 : F) ≠ 0) :
    projective (result (calculate P256DoubleField.field input)) = SchoofProjective.double (-3) (projective input) := by
  apply SchoofProjective.Point.ext
  all_goals dsimp only [projective, result, calculate, P256DoubleField.field, SchoofProjective.double]
  all_goals (field_simp [twoNonzero]; ring)

variable [DecidableEq F]

theorem affine_double_host (input : SchoofProjective.Point F) :
    SchoofProjective.affine (SchoofProjective.double (-3) input) =
      SchoofProjective.affine (SchoofProjective.doubleHost (-3) input) := by
  by_cases zZero : input.z = 0
  · simp [SchoofProjective.double, SchoofProjective.doubleHost, SchoofProjective.affine, SchoofProjective.infinity, zZero]
  · by_cases yZero : input.y = 0
    · simp [SchoofProjective.double, SchoofProjective.doubleHost, SchoofProjective.affine, SchoofProjective.infinity, yZero]
    · simp only [SchoofProjective.doubleHost, zZero, yZero, or_self, ↓reduceIte]

theorem field_group (b : F) (input : Point F) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (twoNonzero : (2 : F) ≠ 0) (represents : JacobianGroupArithmetic.Represents (-3) b (projective input) P) :
    JacobianGroupArithmetic.Represents (-3) b (projective (result (calculate P256DoubleField.field input))) (P + P) := by
  rw [field_formula input twoNonzero, JacobianGroupArithmetic.Represents, affine_double_host]
  exact JacobianGroupArithmetic.double_group (-3) b (projective input) P twoNonzero represents

variable [CharP F P256CarryFault.prime]

omit [DecidableEq F] in
theorem raw_formula (input : Point Nat)
    (within : input.x < P256CarryFault.limbModulus ∧ input.y < P256CarryFault.limbModulus ∧ input.z < P256CarryFault.limbModulus)
    (safe : P256DoubleField.Safe input) :
    projective (P256DoubleField.decoded (result (calculate P256RawPointOps.integers input))) =
      SchoofProjective.double (-3 : F) (projective (P256DoubleField.decoded input)) := by
  have related := P256DoubleField.complete_field_output (F := F) input within safe
  have same : projective (P256DoubleField.decoded (F := F) (result (calculate P256RawPointOps.integers input))) =
      projective (result (calculate P256DoubleField.field (P256DoubleField.decoded input))) := by
    exact SchoofProjective.Point.ext related.1 related.2.1 related.2.2
  exact same.trans (field_formula _ P256FieldPrimitives.two_nonzero)

theorem raw_group (b : F) (input : Point Nat) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : input.x < P256CarryFault.limbModulus ∧ input.y < P256CarryFault.limbModulus ∧ input.z < P256CarryFault.limbModulus)
    (safe : P256DoubleField.Safe input)
    (represents : JacobianGroupArithmetic.Represents (-3) b (projective (P256DoubleField.decoded input)) P) :
    JacobianGroupArithmetic.Represents (-3) b
      (projective (P256DoubleField.decoded (result (calculate P256RawPointOps.integers input)))) (P + P) := by
  rw [raw_formula input within safe, JacobianGroupArithmetic.Represents, affine_double_host]
  exact JacobianGroupArithmetic.double_group (-3) b _ P P256FieldPrimitives.two_nonzero represents

end Cryptopals.P256DoubleGeometry
