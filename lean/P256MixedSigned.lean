import P256MixedCorrect

set_option autoImplicit false

/-! The original full-width sign-controlled input negation, followed by
the complete mixed-add computation. Zero negation may retain p rather than
canonical zero; the literal and raw routes agree on that representation. -/
namespace Cryptopals.P256MixedSigned

open P256PointAlgebra P256CarryLimb

def rightWords (right : Point Words) (sign : Nat) : Point Words :=
  ⟨right.x, P256PointPrimitiveAPI.negate right.y sign, P256MixedOutputProgram.one⟩

def rightIntegers (right : Point Nat) (sign : Nat) : Point Nat :=
  ⟨right.x, P256NegLimb.value right.y sign, pack P256MixedOutputProgram.one⟩

theorem point_bounds (x y z : Words) (hx : bounded x) (hy : bounded y) (hz : bounded z) :
    bounded (Point.mk x y z).x ∧ bounded (Point.mk x y z).y ∧ bounded (Point.mk x y z).z := ⟨hx, hy, hz⟩

theorem point_packing (x y z : Words) (a b c : Nat) (hx : pack x = a) (hy : pack y = b) (hz : pack z = c) :
    P256RawPointOps.packed (Point.mk x y z) = Point.mk a b c := point_ext _ _ hx hy hz

theorem signed_bound (right : Point Words) (sign : Nat)
    (within : bounded right.x ∧ bounded right.y) (signBound : sign < radix) :
    bounded (rightWords right sign).x ∧ bounded (rightWords right sign).y ∧ bounded (rightWords right sign).z :=
  point_bounds right.x (P256PointPrimitiveAPI.negate right.y sign) P256MixedOutputProgram.one
    within.1 (P256PointPrimitiveAPI.negate_contract right.y sign within.2 signBound).1 P256MixedOutput.one_bounded

theorem signed_raw_exact (right : Point Words) (sign : Nat)
    (within : bounded right.y) (signBound : sign < radix) :
    P256RawPointOps.packed (rightWords right sign) = rightIntegers (P256RawPointOps.packed right) sign :=
  point_packing right.x (P256PointPrimitiveAPI.negate right.y sign) P256MixedOutputProgram.one
    _ _ _ rfl (P256PointPrimitiveAPI.negate_contract right.y sign within signBound).2 rfl

def runWords (left right : Point Words) (sign selector zeroFlag : Nat) : Option (Point Words) :=
  P256MixedCorrect.runWords left (rightWords right sign) selector zeroFlag

theorem complete_signed_return (left right : Point Words) (sign selector zeroFlag : Nat)
    (leftBound : bounded left.x ∧ bounded left.y ∧ bounded left.z)
    (rightBound : bounded right.x ∧ bounded right.y) (signBound : sign < radix) :
    ∃ output, runWords left right sign selector zeroFlag = some output ∧
      (bounded output.x ∧ bounded output.y ∧ bounded output.z) ∧ P256RawPointOps.packed output =
        P256MixedCorrect.integerResult (P256RawPointOps.packed left)
          (rightIntegers (P256RawPointOps.packed right) sign) selector zeroFlag := by
  obtain ⟨output, returned, within, raw⟩ := P256MixedCorrect.unconditional_source_return left (rightWords right sign)
    selector zeroFlag leftBound (signed_bound right sign rightBound signBound)
  rw [signed_raw_exact right sign rightBound.2 signBound] at raw
  exact ⟨output, returned, within, raw⟩

variable {F : Type*} [Field F] [CharP F P256CarryFault.prime]

theorem one_decoded : (P256FieldPrimitives.decode (pack P256MixedOutputProgram.one) : F) = 1 := by
  rw [P256MixedOutput.one_packed, P256FieldPrimitives.decode, P256FieldPrimitives.cast_mod]
  exact div_self P256FieldPrimitives.modulus_nonzero

theorem signed_decode (input sign : Nat) (within : input < P256CarryFault.limbModulus) :
    (P256FieldPrimitives.decode (P256NegLimb.value input sign) : F) =
      if sign = 0 then P256FieldPrimitives.decode input else -P256FieldPrimitives.decode input := by
  unfold P256NegLimb.value
  by_cases zeroSign : sign = 0
  · simp only [zeroSign, ↓reduceIte]
  · simp only [zeroSign, ↓reduceIte]
    have safe : input ≤ P256CarryFault.prime + P256CarryFault.prime := by
      have large := P256CarryFault.prime_add_gap
      have small := P256CarryFault.gap_lt_prime
      omega
    rw [P256FieldPrimitives.decode_subtract _ _ safe]
    simp [P256FieldPrimitives.decode]

theorem signed_field_input (right : Point Words) (sign : Nat)
    (within : bounded right.y) (signBound : sign < radix) :
    P256DoubleField.decoded (F := F) (P256RawPointOps.packed (rightWords right sign)) =
      ⟨P256FieldPrimitives.decode (pack right.x),
        if sign = 0 then P256FieldPrimitives.decode (pack right.y) else -P256FieldPrimitives.decode (pack right.y), 1⟩ := by
  rw [signed_raw_exact right sign within signBound]
  exact point_ext _ _ rfl (signed_decode _ _ (P256InlineCorrect.pack_bounded right.y within)) one_decoded

end Cryptopals.P256MixedSigned
