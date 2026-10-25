import P256PointAlgebra
import P256PointPrimitiveAPI
import P256SquareCorrect

set_option autoImplicit false

/-! All-raw composition of the literal word primitives. The relation includes
word bounds, so every one of the nineteen reached calls receives valid
unsigned words without a supplied execution or canonicality certificate. -/
namespace Cryptopals.P256RawPointOps

open P256CarryLimb P256PointAlgebra
open P256CarryFault (prime limbModulus)

def multiply (left right : Nat) : Nat :=
  WordMontgomeryReduction.select (radix ^ 4) prime (WordMontgomeryReduction.run radix prime 4 (left * right))

def integers : Ops Nat :=
  ⟨multiply, (fun x => multiply x x), P256RawAddition.addValue,
    (fun x => P256RawAddition.addValue x x), P256RawSubtraction.rawValue, P256HalfWords.halfValue⟩

def words : Ops Words :=
  ⟨P256InternalMulCorrect.multiply, P256SquareCorrect.internalSquare,
    P256InlineCorrect.add, P256InlineCorrect.double,
    P256PointPrimitiveAPI.subtract, P256PointPrimitiveAPI.half⟩

def Related (input : Words) (value : Nat) : Prop := bounded input ∧ pack input = value

def packed (input : Point Words) : Point Nat := ⟨pack input.x, pack input.y, pack input.z⟩

theorem multiply_bounded (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus) :
    multiply left right < limbModulus := by
  rw [← radix_four] at leftBound rightBound ⊢
  exact WordMontgomeryReduction.reduced_product_bounded radix prime P256MontgomeryFold.coefficient 4 left right
    (by decide) P256MontgomeryFold.parameter_identity P256MontgomeryFold.parameter_bounds.2.2.2 leftBound rightBound

theorem multiply_residue (left right : Nat) (leftBound : left < limbModulus) (rightBound : right < limbModulus) :
    limbModulus * multiply left right ≡ left * right [MOD prime] := by
  rw [← radix_four] at leftBound rightBound ⊢
  exact WordMontgomeryReduction.reduced_product_modEq radix prime P256MontgomeryFold.coefficient 4 left right
    (by decide) P256MontgomeryFold.parameter_identity P256MontgomeryFold.parameter_bounds.2.2.2 leftBound rightBound

theorem primitive_relation : OpRel Related words integers := by
  constructor
  · intro a b c d left right
    have law := P256InternalMulCorrect.multiply_contract a b left.1 right.1
    refine ⟨law.1, ?_⟩
    change pack (P256InternalMulCorrect.multiply a b) = multiply c d
    rw [law.2, left.2, right.2]
    rfl
  · intro a b input
    have law := P256SquareCorrect.internal_contract a input.1
    refine ⟨law.1, ?_⟩
    change pack (P256SquareCorrect.internalSquare a) = multiply b b
    rw [law.2]
    simp only [P256SquareSource.value, multiply, input.2, Nat.pow_two]
    rfl
  · intro a b c d left right
    have law := P256InlineCorrect.add_contract a b left.1 right.1
    exact ⟨law.1, law.2.trans (congrArg₂ P256RawAddition.addValue left.2 right.2)⟩
  · intro a b input
    have law := P256InlineCorrect.double_contract a input.1
    refine ⟨law.1, ?_⟩
    change pack (P256InlineCorrect.double a) = P256RawAddition.addValue b b
    rw [law.2, input.2, P256RawAddition.double_eq]
  · intro a b c d left right
    have law := P256PointPrimitiveAPI.subtract_contract a b left.1 right.1
    exact ⟨law.1, law.2.trans (congrArg₂ P256RawSubtraction.rawValue left.2 right.2)⟩
  · intro a b input
    have law := P256PointPrimitiveAPI.half_contract a input.1
    exact ⟨law.1, law.2.trans (congrArg P256HalfWords.halfValue input.2)⟩

theorem input_related (input : Point Words) (within : bounded input.x ∧ bounded input.y ∧ bounded input.z) :
    PointRel Related input (packed input) := ⟨⟨within.1, rfl⟩, ⟨within.2.1, rfl⟩, ⟨within.2.2, rfl⟩⟩

theorem complete_trace (input : Point Words) (within : bounded input.x ∧ bounded input.y ∧ bounded input.z) :
    TraceRel Related (calculate words input) (calculate integers (packed input)) :=
  calculate_related Related words integers primitive_relation input (packed input) (input_related input within)

theorem complete_output (input : Point Words) (within : bounded input.x ∧ bounded input.y ∧ bounded input.z) :
    PointRel Related (result (calculate words input)) (result (calculate integers (packed input))) :=
  result_related Related _ _ (complete_trace input within)

theorem unpack_related (value : Nat) (within : value < limbModulus) : Related (unpack value) value :=
  ⟨unpack_bounded value, pack_unpack value (by rwa [radix_four])⟩

theorem integer_primitive_bounds : OpRel (fun left right : Nat => left = right ∧ left < limbModulus) integers integers := by
  constructor
  · intro a b c d left right
    exact ⟨congrArg₂ multiply left.1 right.1, multiply_bounded a b left.2 right.2⟩
  · intro a b input
    exact ⟨congrArg (fun x => multiply x x) input.1, multiply_bounded a a input.2 input.2⟩
  · intro a b c d left right
    exact ⟨congrArg₂ P256RawAddition.addValue left.1 right.1, P256RawAddition.value_bounded a b⟩
  · intro a b input
    exact ⟨congrArg (fun x => P256RawAddition.addValue x x) input.1, P256RawAddition.value_bounded a a⟩
  · intro a b c d left right
    exact ⟨congrArg₂ P256RawSubtraction.rawValue left.1 right.1, P256RawSubtraction.value_bounded a b left.2 right.2⟩
  · intro a b input
    exact ⟨congrArg P256HalfWords.halfValue input.1, P256HalfWords.value_bounded a input.2⟩

theorem every_raw_value_bounded (input : Point Nat) (within : input.x < limbModulus ∧ input.y < limbModulus ∧ input.z < limbModulus) :
    TraceRel (fun left right : Nat => left = right ∧ left < limbModulus) (calculate integers input) (calculate integers input) :=
  calculate_related _ integers integers integer_primitive_bounds input input
    ⟨⟨rfl, within.1⟩, ⟨rfl, within.2.1⟩, ⟨rfl, within.2.2⟩⟩

end Cryptopals.P256RawPointOps
