import P256AddField
import P256DoubleGeometry

set_option autoImplicit false

/-! Exact full-add geometry and the exceptions present in this source.
The source body is the distinct-point formula; it has no equality/infinity
repair branch. Opposite finite points remain in its valid group domain. -/
namespace Cryptopals.P256AddGeometry

open P256PointAlgebra P256DoubleGeometry

variable {F : Type*} [Field F]

theorem field_formula (left right : Point F) :
    projective (P256AddAlgebra.result (P256AddAlgebra.calculate P256DoubleField.field left right)) =
      SchoofProjective.addDistinct (projective left) (projective right) := by
  apply SchoofProjective.Point.ext
  all_goals dsimp only [projective, P256AddAlgebra.result, P256AddAlgebra.calculate,
    P256DoubleField.field, SchoofProjective.addDistinct, SchoofProjective.crossX, SchoofProjective.crossY]
  all_goals ring

variable [DecidableEq F]

theorem cross_x_zero_output (left right : SchoofProjective.Point F) (sameX : SchoofProjective.crossX left right = 0) :
    SchoofProjective.affine (SchoofProjective.addDistinct left right) = none := by
  simp [SchoofProjective.addDistinct, SchoofProjective.affine, sameX]

omit [DecidableEq F] in
theorem equal_cross_output (left right : SchoofProjective.Point F)
    (sameX : SchoofProjective.crossX left right = 0) (sameY : SchoofProjective.crossY left right = 0) :
    SchoofProjective.addDistinct left right = ⟨0, 0, 0⟩ := by
  simp [SchoofProjective.addDistinct, sameX, sameY]

omit [DecidableEq F] in
theorem equal_coordinates_output (point : SchoofProjective.Point F) :
    SchoofProjective.addDistinct point point = ⟨0, 0, 0⟩ :=
  equal_cross_output point point (by simp [SchoofProjective.crossX]) (by simp [SchoofProjective.crossY])

theorem equal_coordinates_affine (point : SchoofProjective.Point F) :
    SchoofProjective.affine (SchoofProjective.addDistinct point point) = none := by
  rw [equal_coordinates_output]
  simp [SchoofProjective.affine]

theorem left_infinity_output (left right : SchoofProjective.Point F) (zero : left.z = 0) :
    SchoofProjective.affine (SchoofProjective.addDistinct left right) = none := by
  simp [SchoofProjective.addDistinct, SchoofProjective.affine, zero]

theorem right_infinity_output (left right : SchoofProjective.Point F) (zero : right.z = 0) :
    SchoofProjective.affine (SchoofProjective.addDistinct left right) = none := by
  simp [SchoofProjective.addDistinct, SchoofProjective.affine, zero]

theorem left_infinity_failure (a : F) (left right : SchoofProjective.Point F)
    (zero : left.z = 0) (finite : right.z ≠ 0) :
    SchoofProjective.affine (SchoofProjective.addDistinct left right) ≠
      SchoofProjective.affine (SchoofProjective.addHost a left right) := by
  rw [left_infinity_output left right zero]
  simp [SchoofProjective.addHost, SchoofProjective.affine, zero, finite]

theorem right_infinity_failure (a : F) (left right : SchoofProjective.Point F)
    (finite : left.z ≠ 0) (zero : right.z = 0) :
    SchoofProjective.affine (SchoofProjective.addDistinct left right) ≠
      SchoofProjective.affine (SchoofProjective.addHost a left right) := by
  rw [right_infinity_output left right zero]
  simp [SchoofProjective.addHost, SchoofProjective.affine, zero, finite]

theorem equal_coordinates_failure (a : F) (point : SchoofProjective.Point F)
    (finite : point.z ≠ 0) (ordinate : point.y ≠ 0) (twoNonzero : (2 : F) ≠ 0) :
    SchoofProjective.affine (SchoofProjective.addDistinct point point) ≠
      SchoofProjective.affine (SchoofProjective.doubleHost a point) := by
  rw [equal_coordinates_affine]
  have z : 2 * point.y * point.z ≠ 0 := mul_ne_zero (mul_ne_zero twoNonzero ordinate) finite
  simp [SchoofProjective.doubleHost, SchoofProjective.double, SchoofProjective.affine, finite, ordinate, z]

theorem coincident_input_failure (a : F) (left right : SchoofProjective.Point F)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (sameX : SchoofProjective.crossX left right = 0) (sameY : SchoofProjective.crossY left right = 0)
    (ordinate : left.y ≠ 0) (twoNonzero : (2 : F) ≠ 0) :
    SchoofProjective.affine (SchoofProjective.addDistinct left right) ≠
      SchoofProjective.affine (SchoofProjective.addHost a left right) := by
  rw [cross_x_zero_output left right sameX, SchoofProjective.addHost_equal a left right leftFinite rightFinite sameX sameY]
  have z : 2 * left.y * left.z ≠ 0 := mul_ne_zero (mul_ne_zero twoNonzero ordinate) leftFinite
  simp [SchoofProjective.doubleHost, SchoofProjective.double, SchoofProjective.affine, leftFinite, ordinate, z]

theorem coincident_vertical_agreement (a : F) (left right : SchoofProjective.Point F)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (sameX : SchoofProjective.crossX left right = 0) (sameY : SchoofProjective.crossY left right = 0)
    (vertical : left.y = 0) :
    SchoofProjective.affine (SchoofProjective.addDistinct left right) =
      SchoofProjective.affine (SchoofProjective.addHost a left right) := by
  rw [cross_x_zero_output left right sameX, SchoofProjective.addHost_equal a left right leftFinite rightFinite sameX sameY]
  simp [SchoofProjective.doubleHost, SchoofProjective.affine, SchoofProjective.infinity, vertical]

def GroupDomain (left right : SchoofProjective.Point F) : Prop :=
  (left.z = 0 ∧ right.z = 0) ∨
    (left.z ≠ 0 ∧ right.z ≠ 0 ∧
      (SchoofProjective.crossX left right ≠ 0 ∨ SchoofProjective.crossY left right ≠ 0 ∨ left.y = 0))

theorem finite_host_agreement (a : F) (left right : SchoofProjective.Point F)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (nonEqual : SchoofProjective.crossX left right ≠ 0 ∨ SchoofProjective.crossY left right ≠ 0) :
    SchoofProjective.affine (SchoofProjective.addDistinct left right) =
      SchoofProjective.affine (SchoofProjective.addHost a left right) := by
  by_cases sameX : SchoofProjective.crossX left right = 0
  · have differentY := nonEqual.resolve_left (not_not.mpr sameX)
    rw [cross_x_zero_output left right sameX]
    symm
    exact SchoofProjective.addHost_opposite a left right leftFinite rightFinite sameX differentY
  · simp only [SchoofProjective.addHost, leftFinite, rightFinite, sameX, ↓reduceIte]

theorem exact_group_domain (a : F) (left right : SchoofProjective.Point F) (twoNonzero : (2 : F) ≠ 0) :
    SchoofProjective.affine (SchoofProjective.addDistinct left right) =
      SchoofProjective.affine (SchoofProjective.addHost a left right) ↔ GroupDomain left right := by
  by_cases leftZero : left.z = 0
  · by_cases rightZero : right.z = 0
    · have equal : SchoofProjective.affine (SchoofProjective.addDistinct left right) =
          SchoofProjective.affine (SchoofProjective.addHost a left right) := by
        rw [left_infinity_output left right leftZero]
        simp [SchoofProjective.addHost, SchoofProjective.affine, leftZero, rightZero]
      exact iff_of_true equal (Or.inl ⟨leftZero, rightZero⟩)
    · exact iff_of_false (left_infinity_failure a left right leftZero rightZero)
        (by simp [GroupDomain, leftZero, rightZero])
  · by_cases rightZero : right.z = 0
    · exact iff_of_false (right_infinity_failure a left right leftZero rightZero)
        (by simp [GroupDomain, leftZero, rightZero])
    · by_cases sameX : SchoofProjective.crossX left right = 0
      · by_cases sameY : SchoofProjective.crossY left right = 0
        · by_cases vertical : left.y = 0
          · exact iff_of_true (coincident_vertical_agreement a left right leftZero rightZero sameX sameY vertical)
              (Or.inr ⟨leftZero, rightZero, Or.inr (Or.inr vertical)⟩)
          · exact iff_of_false (coincident_input_failure a left right leftZero rightZero sameX sameY vertical twoNonzero)
              (by simp [GroupDomain, leftZero, rightZero, sameX, sameY, vertical])
        · exact iff_of_true (finite_host_agreement a left right leftZero rightZero (Or.inr sameY))
            (Or.inr ⟨leftZero, rightZero, Or.inr (Or.inl sameY)⟩)
      · exact iff_of_true (finite_host_agreement a left right leftZero rightZero (Or.inl sameX))
          (Or.inr ⟨leftZero, rightZero, Or.inl sameX⟩)

theorem field_group (a b : F) (left right : Point F) (P Q : (AffinePointArithmetic.curve a b).Point)
    (twoNonzero : (2 : F) ≠ 0) (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (nonEqual : SchoofProjective.crossX (projective left) (projective right) ≠ 0 ∨
      SchoofProjective.crossY (projective left) (projective right) ≠ 0)
    (leftRep : JacobianGroupArithmetic.Represents a b (projective left) P)
    (rightRep : JacobianGroupArithmetic.Represents a b (projective right) Q) :
    JacobianGroupArithmetic.Represents a b
      (projective (P256AddAlgebra.result (P256AddAlgebra.calculate P256DoubleField.field left right))) (P + Q) := by
  rw [field_formula, JacobianGroupArithmetic.Represents, finite_host_agreement a _ _ leftFinite rightFinite nonEqual]
  exact JacobianGroupArithmetic.add_group a b _ _ P Q twoNonzero leftRep rightRep

variable [CharP F P256CarryFault.prime]

omit [DecidableEq F] in
theorem raw_formula (left right : Point Nat)
    (leftBound : left.x < P256CarryFault.limbModulus ∧ left.y < P256CarryFault.limbModulus ∧ left.z < P256CarryFault.limbModulus)
    (rightBound : right.x < P256CarryFault.limbModulus ∧ right.y < P256CarryFault.limbModulus ∧ right.z < P256CarryFault.limbModulus)
    (safe : P256AddField.Safe left right) :
    projective (P256DoubleField.decoded (P256AddAlgebra.result (P256AddAlgebra.calculate P256RawPointOps.integers left right))) =
      SchoofProjective.addDistinct (projective (P256DoubleField.decoded (F := F) left)) (projective (P256DoubleField.decoded right)) := by
  have related := P256AddField.complete_field_output (F := F) left right leftBound rightBound safe
  have same : projective (P256DoubleField.decoded (F := F) (P256AddAlgebra.result (P256AddAlgebra.calculate P256RawPointOps.integers left right))) =
      projective (P256AddAlgebra.result (P256AddAlgebra.calculate P256DoubleField.field (P256DoubleField.decoded left) (P256DoubleField.decoded right))) :=
    SchoofProjective.Point.ext related.1 related.2.1 related.2.2
  exact same.trans (field_formula _ _)

end Cryptopals.P256AddGeometry
