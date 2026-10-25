import P256AddGeometry

set_option autoImplicit false

/-! Derive the raw distinct-add geometric domain from the represented
group points. No canonical-coordinate hypothesis is needed. -/
namespace Cryptopals.JacobianRepresentedDomain

variable {F : Type*} [Field F] [DecidableEq F]

theorem infinity_iff_zero (a b : F) (coordinates : SchoofProjective.Point F)
    (P : (AffinePointArithmetic.curve a b).Point)
    (represents : JacobianGroupArithmetic.Represents a b coordinates P) : coordinates.z = 0 ↔ P = 0 := by
  constructor
  · intro zeroZ
    apply AffinePointArithmetic.encode_injective a b
    rw [← represents]
    simp [SchoofProjective.affine, zeroZ, AffinePointArithmetic.encode_zero]
  · intro zeroPoint
    by_contra finite
    have impossible := represents
    simp [JacobianGroupArithmetic.Represents, SchoofProjective.affine, finite, zeroPoint,
      AffinePointArithmetic.encode_zero] at impossible

theorem equal_cross_implies_equal (a b : F) (left right : SchoofProjective.Point F)
    (P Q : (AffinePointArithmetic.curve a b).Point)
    (leftFinite : left.z ≠ 0) (rightFinite : right.z ≠ 0)
    (leftRep : JacobianGroupArithmetic.Represents a b left P)
    (rightRep : JacobianGroupArithmetic.Represents a b right Q)
    (sameX : SchoofProjective.crossX left right = 0) (sameY : SchoofProjective.crossY left right = 0) : P = Q := by
  apply AffinePointArithmetic.encode_injective a b
  rw [← leftRep, ← rightRep]
  simp only [SchoofProjective.affine, leftFinite, rightFinite, ↓reduceIte]
  exact congrArg some (Prod.ext
    ((SchoofProjective.crossX_zero_iff_affine_x_eq left right leftFinite rightFinite).1 sameX)
    ((SchoofProjective.crossY_zero_iff_affine_y_eq left right leftFinite rightFinite).1 sameY))

theorem nonzero_distinct_domain (a b : F) (left right : SchoofProjective.Point F)
    (P Q : (AffinePointArithmetic.curve a b).Point)
    (leftRep : JacobianGroupArithmetic.Represents a b left P)
    (rightRep : JacobianGroupArithmetic.Represents a b right Q)
    (leftNonzero : P ≠ 0) (rightNonzero : Q ≠ 0) (distinct : P ≠ Q) :
    P256AddGeometry.GroupDomain left right := by
  have leftFinite : left.z ≠ 0 := fun zeroZ => leftNonzero ((infinity_iff_zero a b left P leftRep).1 zeroZ)
  have rightFinite : right.z ≠ 0 := fun zeroZ => rightNonzero ((infinity_iff_zero a b right Q rightRep).1 zeroZ)
  refine Or.inr ⟨leftFinite, rightFinite, ?_⟩
  by_cases sameX : SchoofProjective.crossX left right = 0
  · exact Or.inr (Or.inl (fun sameY => distinct (equal_cross_implies_equal a b left right P Q
      leftFinite rightFinite leftRep rightRep sameX sameY)))
  · exact Or.inl sameX

end Cryptopals.JacobianRepresentedDomain
