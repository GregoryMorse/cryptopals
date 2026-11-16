import P256ScalarGroupPrimitives

set_option autoImplicit false

/-! Normalize raw Montgomery/Jacobian output before comparing it. A finite
off-curve output remains a coordinate pair, never an invented group point.
An absent API result is handled in the caller, separately from infinity. -/
namespace Cryptopals.P256ObservationCoordinates

open P256PointAlgebra (Point)
open P256CarryFault P256ScalarGroupPrimitives

variable {F : Type*} [Field F] [DecidableEq F]

def normalize (raw : Point Nat) : AffinePointArithmetic.Raw F :=
  SchoofProjective.affine (imported raw)

def fullMatch (raw : Point Nat) (expected : AffinePointArithmetic.Raw F) : Bool :=
  decide (normalize raw = expected)

def xCoordinate : AffinePointArithmetic.Raw F → Option F
  | none => none
  | some (x, _) => some x

def xMatch (raw : Point Nat) (expected : AffinePointArithmetic.Raw F) : Bool :=
  decide (xCoordinate (normalize raw) = xCoordinate expected)

theorem full_match_iff (raw : Point Nat) (expected : AffinePointArithmetic.Raw F) :
    fullMatch raw expected = true ↔ normalize raw = expected := by
  simp only [fullMatch, decide_eq_true_eq]

theorem full_match_group_iff (b : F) (raw : Point Nat)
    (expected : (AffinePointArithmetic.curve (-3) b).Point) :
    fullMatch raw (AffinePointArithmetic.encode expected) = true ↔ Rep b raw expected := by
  exact full_match_iff raw _

theorem normalize_infinity_iff [CharP F prime] (raw : Point Nat) :
    normalize (F := F) raw = none ↔ raw.z % prime = 0 := by
  have zero := decode_zero_iff (F := F) raw.z
  change (if (imported (F := F) raw).z = 0 then none else some _) = none ↔ _
  simp only [ite_eq_left_iff, reduceCtorEq, imp_false, not_not]
  exact zero

theorem normalize_finite [CharP F prime] (raw : Point Nat) (finite : raw.z % prime ≠ 0) :
    normalize (F := F) raw = some
      ((imported (F := F) raw).x / (imported raw).z ^ 2,
       (imported (F := F) raw).y / (imported raw).z ^ 3) := by
  have nonzero : (imported (F := F) raw).z ≠ 0 := by
    exact fun zero => finite ((decode_zero_iff (F := F) raw.z).1 zero)
  simp only [normalize, SchoofProjective.affine, nonzero, ↓reduceIte]

theorem raw_infinity_matches [CharP F prime] (b : F) (raw : Point Nat) (zero : raw.z % prime = 0) :
    fullMatch raw (AffinePointArithmetic.encode (0 : (AffinePointArithmetic.curve (-3) b).Point)) = true := by
  rw [full_match_group_iff]
  exact infinity_group b raw zero

theorem invalid_representation_does_not_match (b : F) (raw : Point Nat)
    (invalid : ¬ ∃ P : (AffinePointArithmetic.curve (-3) b).Point, Rep b raw P)
    (expected : (AffinePointArithmetic.curve (-3) b).Point) :
    fullMatch raw (AffinePointArithmetic.encode expected) = false := by
  cases h : fullMatch raw (AffinePointArithmetic.encode expected) with
  | false => rfl
  | true => exact False.elim (invalid ⟨expected, (full_match_group_iff b raw expected).1 h⟩)

theorem full_match_implies_x_match (raw : Point Nat) (expected : AffinePointArithmetic.Raw F)
    (same : fullMatch raw expected = true) : xMatch raw expected = true := by
  simp only [xMatch, decide_eq_true_eq]
  exact congrArg xCoordinate ((full_match_iff raw expected).1 same)

omit [DecidableEq F] in
theorem x_negate (raw : AffinePointArithmetic.Raw F) :
    xCoordinate (AffinePointArithmetic.negate raw) = xCoordinate raw := by
  cases raw with
  | none => rfl
  | some pair => cases pair; rfl

omit [DecidableEq F] in
theorem encoded_x_negate (b : F) (P : (AffinePointArithmetic.curve (-3) b).Point) :
    xCoordinate (AffinePointArithmetic.encode (-P)) = xCoordinate (AffinePointArithmetic.encode P) := by
  rw [← AffinePointArithmetic.encode_negate]
  exact x_negate _

omit [DecidableEq F] in
theorem encoded_x_equal_iff (b : F) (P Q : (AffinePointArithmetic.curve (-3) b).Point) :
    xCoordinate (AffinePointArithmetic.encode P) = xCoordinate (AffinePointArithmetic.encode Q) ↔
      P = Q ∨ P = -Q := by
  constructor
  · intro same
    cases P with
    | zero =>
        cases Q with
        | zero => exact Or.inl rfl
        | some x y onCurve => simp [AffinePointArithmetic.encode, xCoordinate] at same
    | some x y onCurve =>
        cases Q with
        | zero => simp [AffinePointArithmetic.encode, xCoordinate] at same
        | some u v otherOnCurve =>
            have sameX : x = u := by
              simpa only [AffinePointArithmetic.encode, xCoordinate, Option.some.injEq] using same
            rcases AffinePointArithmetic.equal_x_same_or_opposite (-3) b x y u v
                onCurve.1 otherOnCurve.1 sameX with sameY | opposite
            · left
              apply AffinePointArithmetic.encode_injective (-3) b
              simp only [AffinePointArithmetic.encode, sameX, sameY]
            · right
              apply AffinePointArithmetic.encode_injective (-3) b
              rw [← AffinePointArithmetic.encode_negate]
              have sameY : y = -v := eq_neg_iff_add_eq_zero.mpr opposite
              simp only [AffinePointArithmetic.encode, AffinePointArithmetic.negate, sameX, sameY]
  · rintro (rfl | same)
    · rfl
    · rw [same, encoded_x_negate]

theorem represented_x_match_iff (b : F) (raw : Point Nat)
    (P Q : (AffinePointArithmetic.curve (-3) b).Point) (represents : Rep b raw P) :
    xMatch raw (AffinePointArithmetic.encode Q) = true ↔ P = Q ∨ P = -Q := by
  simp only [xMatch, decide_eq_true_eq]
  rw [show normalize raw = AffinePointArithmetic.encode P from represents]
  exact encoded_x_equal_iff b P Q

theorem represented_full_match_iff (b : F) (raw : Point Nat)
    (P Q : (AffinePointArithmetic.curve (-3) b).Point) (represents : Rep b raw P) :
    fullMatch raw (AffinePointArithmetic.encode Q) = true ↔ P = Q := by
  rw [full_match_iff, show normalize raw = AffinePointArithmetic.encode P from represents]
  exact (AffinePointArithmetic.encode_injective (-3) b).eq_iff

theorem negative_is_x_indistinguishable (b : F) (raw : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (represents : Rep b raw (-P)) :
    xMatch raw (AffinePointArithmetic.encode P) = true := by
  exact (represented_x_match_iff b raw (-P) P represents).2 (Or.inr rfl)

theorem nontrivial_negative_fails_full_match (b : F) (raw : Point Nat)
    (P : (AffinePointArithmetic.curve (-3) b).Point) (represents : Rep b raw (-P))
    (distinct : -P ≠ P) : fullMatch raw (AffinePointArithmetic.encode P) = false := by
  cases h : fullMatch raw (AffinePointArithmetic.encode P) with
  | false => rfl
  | true => exact False.elim (distinct ((represented_full_match_iff b raw (-P) P represents).1 h))

end Cryptopals.P256ObservationCoordinates
