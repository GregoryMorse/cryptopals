import P256MixedSigned

set_option autoImplicit false

/-! Group interpretation of complete mixed addition. Range and geometric
conditions are required only on the branch that actually publishes the
arithmetic result; either SIMD bypass needs no such condition. -/
namespace Cryptopals.P256MixedGroup

open P256PointAlgebra P256CarryLimb

variable {F : Type*} [Field F] [DecidableEq F] [CharP F P256CarryFault.prime]

def imported (input : Point Words) : SchoofProjective.Point F :=
  P256DoubleGeometry.projective (P256DoubleField.decoded (P256RawPointOps.packed input))

def rightImported (input : Point Words) : SchoofProjective.Point F :=
  P256MixedGeometry.affineRight (P256DoubleField.decoded (P256RawPointOps.packed input))

omit [DecidableEq F] in
theorem right_bypass (left right : Point Words) (selector zeroFlag : Nat)
    (zeroLow : zeroFlag % P256SimdLane.laneRadix = 0) :
    imported (F := F) (P256MixedCorrect.wordResult left right selector zeroFlag) = rightImported right := by
  apply SchoofProjective.Point.ext
  all_goals simp only [P256MixedCorrect.wordResult, P256MixedCorrect.choose, zeroLow, ↓reduceIte,
    imported, rightImported, P256RawPointOps.packed, P256DoubleField.decoded,
    P256DoubleGeometry.projective, P256MixedGeometry.affineRight, P256MixedSigned.one_decoded]

omit [DecidableEq F] [CharP F P256CarryFault.prime] in
theorem left_bypass (left right : Point Words) (selector zeroFlag : Nat)
    (zeroLow : zeroFlag % P256SimdLane.laneRadix ≠ 0)
    (selLow : selector % P256SimdLane.laneRadix = 0) :
    imported (F := F) (P256MixedCorrect.wordResult left right selector zeroFlag) = imported left := by
  simp only [P256MixedCorrect.wordResult, P256MixedCorrect.choose, zeroLow, selLow, ↓reduceIte]

omit [DecidableEq F] in
theorem literal_core_formula (left right : Point Words) (selector zeroFlag : Nat)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z)
    (safe : P256MixedField.Safe (P256RawPointOps.packed left) (P256RawPointOps.packed right))
    (zeroLow : zeroFlag % P256SimdLane.laneRadix ≠ 0)
    (selLow : selector % P256SimdLane.laneRadix ≠ 0) :
    imported (F := F) (P256MixedCorrect.wordResult left right selector zeroFlag) =
      SchoofProjective.addDistinct (imported left) (rightImported right) := by
  simp only [P256MixedCorrect.wordResult, P256MixedCorrect.choose, zeroLow, selLow, ↓reduceIte]
  unfold imported
  rw [P256MixedCorrect.exact_raw_core left right leftBound rightBound]
  exact P256MixedGeometry.raw_formula _ _ (P256DoubleCorrect.packed_input_bounded left leftBound)
    (P256DoubleCorrect.packed_input_bounded right rightBound) safe

theorem exact_core_domain (a : F) (left right : Point Words) (selector zeroFlag : Nat)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z)
    (safe : P256MixedField.Safe (P256RawPointOps.packed left) (P256RawPointOps.packed right))
    (zeroLow : zeroFlag % P256SimdLane.laneRadix ≠ 0)
    (selLow : selector % P256SimdLane.laneRadix ≠ 0) :
    SchoofProjective.affine (imported (F := F) (P256MixedCorrect.wordResult left right selector zeroFlag)) =
      SchoofProjective.affine (SchoofProjective.addHost a (imported left) (rightImported right)) ↔
        P256MixedGeometry.GroupDomain (P256DoubleField.decoded (F := F) (P256RawPointOps.packed left))
          (P256DoubleField.decoded (P256RawPointOps.packed right)) := by
  rw [literal_core_formula left right selector zeroFlag leftBound rightBound safe zeroLow selLow]
  unfold imported rightImported
  rw [← P256MixedGeometry.field_formula]
  exact P256MixedGeometry.exact_group_domain a _ _ P256FieldPrimitives.two_nonzero

def target (a b : F) (selector zeroFlag : Nat) (P Q : (AffinePointArithmetic.curve a b).Point) :
    (AffinePointArithmetic.curve a b).Point :=
  if zeroFlag % P256SimdLane.laneRadix = 0 then Q
  else if selector % P256SimdLane.laneRadix = 0 then P else P + Q

theorem complete_selected_group (a b : F) (left right : Point Words) (selector zeroFlag : Nat)
    (P Q : (AffinePointArithmetic.curve a b).Point)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z)
    (safe : zeroFlag % P256SimdLane.laneRadix ≠ 0 → selector % P256SimdLane.laneRadix ≠ 0 →
      P256MixedField.Safe (P256RawPointOps.packed left) (P256RawPointOps.packed right))
    (domain : zeroFlag % P256SimdLane.laneRadix ≠ 0 → selector % P256SimdLane.laneRadix ≠ 0 →
      P256MixedGeometry.GroupDomain (P256DoubleField.decoded (F := F) (P256RawPointOps.packed left))
        (P256DoubleField.decoded (P256RawPointOps.packed right)))
    (leftRep : JacobianGroupArithmetic.Represents a b (imported left) P)
    (rightRep : JacobianGroupArithmetic.Represents a b (rightImported right) Q) :
    ∃ output, P256MixedCorrect.runWords left right selector zeroFlag = some output ∧
      JacobianGroupArithmetic.Represents a b (imported output) (target a b selector zeroFlag P Q) := by
  refine ⟨P256MixedCorrect.wordResult left right selector zeroFlag,
    P256MixedCorrect.words_return left right selector zeroFlag leftBound rightBound, ?_⟩
  by_cases zeroLow : zeroFlag % P256SimdLane.laneRadix = 0
  · rw [right_bypass left right selector zeroFlag zeroLow]
    simpa only [target, zeroLow, ↓reduceIte] using rightRep
  · by_cases selLow : selector % P256SimdLane.laneRadix = 0
    · rw [left_bypass left right selector zeroFlag zeroLow selLow]
      simpa only [target, zeroLow, selLow, ↓reduceIte] using leftRep
    · change SchoofProjective.affine _ = _
      rw [(exact_core_domain a left right selector zeroFlag leftBound rightBound
        (safe zeroLow selLow) zeroLow selLow).2 (domain zeroLow selLow)]
      simpa only [target, zeroLow, selLow, ↓reduceIte, JacobianGroupArithmetic.Represents] using
        JacobianGroupArithmetic.add_group a b _ _ P Q P256FieldPrimitives.two_nonzero leftRep rightRep

theorem signed_right_group (a b : F) (right : Point Words) (sign : Nat)
    (Q : (AffinePointArithmetic.curve a b).Point) (within : bounded right.y) (signBound : sign < radix)
    (rightRep : JacobianGroupArithmetic.Represents a b (rightImported right) Q) :
    JacobianGroupArithmetic.Represents a b (rightImported (P256MixedSigned.rightWords right sign))
      (if sign = 0 then Q else -Q) := by
  change SchoofProjective.affine (P256MixedGeometry.affineRight
    (P256DoubleField.decoded (P256RawPointOps.packed (P256MixedSigned.rightWords right sign)))) = _
  rw [P256MixedSigned.signed_field_input right sign within signBound]
  change SchoofProjective.affine (rightImported (F := F) right) = _ at rightRep
  by_cases signZero : sign = 0
  · simpa [signZero, rightImported, P256MixedGeometry.affineRight, P256DoubleField.decoded,
      P256RawPointOps.packed] using rightRep
  · have negated := congrArg AffinePointArithmetic.negate rightRep
    rw [AffinePointArithmetic.encode_negate] at negated
    simpa [signZero, rightImported, P256MixedGeometry.affineRight, P256DoubleField.decoded,
      P256RawPointOps.packed, SchoofProjective.affine, AffinePointArithmetic.negate] using negated

theorem complete_signed_group (a b : F) (left right : Point Words) (sign selector zeroFlag : Nat)
    (P Q : (AffinePointArithmetic.curve a b).Point)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y) (signBound : sign < radix)
    (safe : zeroFlag % P256SimdLane.laneRadix ≠ 0 → selector % P256SimdLane.laneRadix ≠ 0 →
      P256MixedField.Safe (P256RawPointOps.packed left) (P256RawPointOps.packed (P256MixedSigned.rightWords right sign)))
    (domain : zeroFlag % P256SimdLane.laneRadix ≠ 0 → selector % P256SimdLane.laneRadix ≠ 0 →
      P256MixedGeometry.GroupDomain (P256DoubleField.decoded (F := F) (P256RawPointOps.packed left))
        (P256DoubleField.decoded (P256RawPointOps.packed (P256MixedSigned.rightWords right sign))))
    (leftRep : JacobianGroupArithmetic.Represents a b (imported left) P)
    (rightRep : JacobianGroupArithmetic.Represents a b (rightImported right) Q) :
    ∃ output, P256MixedSigned.runWords left right sign selector zeroFlag = some output ∧
      JacobianGroupArithmetic.Represents a b (imported output)
        (target a b selector zeroFlag P (if sign = 0 then Q else -Q)) :=
  complete_selected_group a b left (P256MixedSigned.rightWords right sign) selector zeroFlag P _
    leftBound (P256MixedSigned.signed_bound right sign rightBound signBound) safe domain leftRep
    (signed_right_group a b right sign Q rightBound.2 signBound rightRep)

abbrev ConcreteField := ZMod P256CarryFault.prime

theorem concrete_selected_group (b : ConcreteField) (left right : Point Words) (selector zeroFlag : Nat)
    (P Q : (AffinePointArithmetic.curve (-3) b).Point)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y ∧ bounded right.z)
    (safe : zeroFlag % P256SimdLane.laneRadix ≠ 0 → selector % P256SimdLane.laneRadix ≠ 0 →
      P256MixedField.Safe (P256RawPointOps.packed left) (P256RawPointOps.packed right))
    (domain : zeroFlag % P256SimdLane.laneRadix ≠ 0 → selector % P256SimdLane.laneRadix ≠ 0 →
      P256MixedGeometry.GroupDomain (P256DoubleField.decoded (F := ConcreteField) (P256RawPointOps.packed left))
        (P256DoubleField.decoded (P256RawPointOps.packed right)))
    (leftRep : JacobianGroupArithmetic.Represents (-3) b (imported left) P)
    (rightRep : JacobianGroupArithmetic.Represents (-3) b (rightImported right) Q) :
    ∃ output, P256MixedCorrect.runWords left right selector zeroFlag = some output ∧
      JacobianGroupArithmetic.Represents (-3) b (imported output) (target (-3) b selector zeroFlag P Q) :=
  complete_selected_group (-3) b left right selector zeroFlag P Q leftBound rightBound safe domain leftRep rightRep

end Cryptopals.P256MixedGroup
