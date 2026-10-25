import P256ScalarRaw
import P256StandaloneNegField

set_option autoImplicit false

/-! Group interpretations of the exact raw operations. The standalone
negation's ordinate condition is unnecessary at projective infinity. -/
namespace Cryptopals.P256ScalarGroupPrimitives

open P256PointAlgebra P256CarryFault P256FieldPrimitives

variable {F : Type*} [Field F] [DecidableEq F] [CharP F prime]

def imported (input : Point Nat) : SchoofProjective.Point F :=
  P256DoubleGeometry.projective (P256DoubleField.decoded input)

def Rep (b : F) (input : Point Nat) (P : (AffinePointArithmetic.curve (-3) b).Point) : Prop :=
  JacobianGroupArithmetic.Represents (-3) b (imported input) P

omit [DecidableEq F] in
theorem decode_zero_iff (value : Nat) : (decode value : F) = 0 ↔ value % prime = 0 := by
  have same := decode_injective_mod (F := F) value 0
  simpa only [decode, Nat.cast_zero, zero_div, Nat.zero_mod] using same

theorem double_group (b : F) (input : Point Nat) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.IntegerBound input) (safe : P256DoubleField.Safe input) (represents : Rep b input P) :
    Rep b (P256TableRaw.integers.double input) (P + P) :=
  P256DoubleGeometry.raw_group b input P within safe represents

theorem add_group (b : F) (left right : Point Nat) (P Q : (AffinePointArithmetic.curve (-3) b).Point)
    (leftBound : P256TableRaw.IntegerBound left) (rightBound : P256TableRaw.IntegerBound right)
    (safe : P256AddField.Safe left right) (domain : P256AddGeometry.GroupDomain (imported (F := F) left) (imported right))
    (leftRep : Rep b left P) (rightRep : Rep b right Q) : Rep b (P256TableRaw.integers.add left right) (P + Q) := by
  change SchoofProjective.affine (P256DoubleGeometry.projective (P256DoubleField.decoded
    (P256AddAlgebra.result (P256AddAlgebra.calculate P256RawPointOps.integers left right)))) = _
  rw [P256AddGeometry.raw_formula left right leftBound rightBound safe]
  change SchoofProjective.affine (SchoofProjective.addDistinct (imported left) (imported right)) = _
  rw [(P256AddGeometry.exact_group_domain (-3) _ _ two_nonzero).2 domain]
  exact JacobianGroupArithmetic.add_group (-3) b _ _ P Q two_nonzero leftRep rightRep

omit [CharP F prime] in
def negative (coordinates : SchoofProjective.Point F) : SchoofProjective.Point F :=
  ⟨coordinates.x, -coordinates.y, coordinates.z⟩

omit [CharP F prime] in
theorem affine_negative (coordinates : SchoofProjective.Point F) :
    SchoofProjective.affine (negative coordinates) = AffinePointArithmetic.negate (SchoofProjective.affine coordinates) := by
  by_cases zeroZ : coordinates.z = 0 <;>
    simp [negative, SchoofProjective.affine, AffinePointArithmetic.negate, zeroZ, neg_div]

omit [CharP F prime] in
theorem negative_group (b : F) (coordinates : SchoofProjective.Point F) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (represents : JacobianGroupArithmetic.Represents (-3) b coordinates P) :
    JacobianGroupArithmetic.Represents (-3) b (negative coordinates) (-P) := by
  rw [JacobianGroupArithmetic.Represents, affine_negative, represents, AffinePointArithmetic.encode_negate]

def SignDomain (input : Point Nat) (sign : Nat) : Prop :=
  sign % P256CarryLimb.radix = 0 ∨ input.y ≤ prime ∨ input.z % prime = 0

omit [DecidableEq F] in
theorem signed_field (input : Point Nat) (sign : Nat) (within : P256TableRaw.IntegerBound input)
    (safe : sign % P256CarryLimb.radix = 0 ∨ input.y ≤ prime) :
    imported (F := F) (P256ScalarRaw.signedIntegers input sign) =
      if sign % P256CarryLimb.radix = 0 then imported input else negative (imported input) := by
  have ordinate := P256StandaloneNegField.safe_decode (F := F) input.y sign within.2.1 safe
  by_cases zeroSign : sign % P256CarryLimb.radix = 0
  all_goals
    apply SchoofProjective.Point.ext
    · simp [imported, P256ScalarRaw.signedIntegers, P256DoubleField.decoded, P256DoubleGeometry.projective, negative, zeroSign]
    · simpa only [imported, P256ScalarRaw.signedIntegers, P256DoubleField.decoded,
        P256DoubleGeometry.projective, negative, zeroSign, ↓reduceIte] using ordinate
    · simp [imported, P256ScalarRaw.signedIntegers, P256DoubleField.decoded, P256DoubleGeometry.projective, negative, zeroSign]

theorem infinity_group (b : F) (input : Point Nat) (zeroZ : input.z % prime = 0) : Rep b input 0 := by
  have z : (imported (F := F) input).z = 0 := (decode_zero_iff input.z).2 zeroZ
  simp [Rep, JacobianGroupArithmetic.Represents, SchoofProjective.affine, z, AffinePointArithmetic.encode_zero]

theorem signed_group (b : F) (input : Point Nat) (sign : Nat) (P : (AffinePointArithmetic.curve (-3) b).Point)
    (within : P256TableRaw.IntegerBound input) (domain : SignDomain input sign) (represents : Rep b input P) :
    Rep b (P256ScalarRaw.signedIntegers input sign) (if sign % P256CarryLimb.radix = 0 then P else -P) := by
  rcases domain with zeroSign | ordered | zeroZ
  · simpa only [Rep, signed_field input sign within (Or.inl zeroSign), zeroSign, ↓reduceIte] using represents
  · rw [Rep, signed_field input sign within (Or.inr ordered)]
    by_cases zeroSign : sign % P256CarryLimb.radix = 0
    · simpa only [Rep, zeroSign, ↓reduceIte] using represents
    · simpa only [zeroSign, ↓reduceIte] using negative_group b (imported input) P represents
  · have z : (imported (F := F) input).z = 0 := (decode_zero_iff input.z).2 zeroZ
    have pointZero : P = 0 := (JacobianRepresentedDomain.infinity_iff_zero (-3) b (imported input) P represents).1 z
    have signedZero : (P256ScalarRaw.signedIntegers input sign).z % prime = 0 := zeroZ
    simpa only [pointZero, neg_zero, ite_self] using infinity_group b _ signedZero

end Cryptopals.P256ScalarGroupPrimitives
