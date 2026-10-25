import P256ScalarRaw
import P256ScalarZero

set_option autoImplicit false

/-! Bounded integer input API for the whole computed raw caller. This
proves successful return and exact arithmetic, without a curve premise. -/
namespace Cryptopals.P256ScalarComplete

open P256CarryLimb P256PointAlgebra

def wordsOf (input : Point Nat) : Point Words := ⟨unpack input.x, unpack input.y, unpack input.z⟩

def Valid (input : Point Nat) (scalar : Nat) : Prop := P256TableRaw.IntegerBound input ∧ scalar < P256CarryFault.limbModulus

instance integerBoundDecidable (input : Point Nat) : Decidable (P256TableRaw.IntegerBound input) := by
  unfold P256TableRaw.IntegerBound P256TableRaw.PointBound
  infer_instance

def run (input : Point Nat) (scalar : Nat) : Option (Point Nat) :=
  if P256TableRaw.IntegerBound input ∧ scalar < P256CarryFault.limbModulus then
    (P256ScalarRaw.runWords (wordsOf input) (unpack scalar)).map P256RawPointOps.packed
  else none

theorem words_bounded (input : Point Nat) : P256TableRaw.WordBound (wordsOf input) :=
  ⟨unpack_bounded input.x, unpack_bounded input.y, unpack_bounded input.z⟩

theorem packed_input (input : Point Nat) (within : P256TableRaw.IntegerBound input) :
    P256RawPointOps.packed (wordsOf input) = input :=
  point_ext _ _ (pack_unpack input.x (radix_four.symm ▸ within.1))
    (pack_unpack input.y (radix_four.symm ▸ within.2.1)) (pack_unpack input.z (radix_four.symm ▸ within.2.2))

theorem packed_bound (input : Point Words) (within : P256TableRaw.WordBound input) : P256TableRaw.IntegerBound (P256RawPointOps.packed input) :=
  ⟨radix_four ▸ pack_lt_radix_four input.x within.1,
    radix_four ▸ pack_lt_radix_four input.y within.2.1, radix_four ▸ pack_lt_radix_four input.z within.2.2⟩

theorem accepted_result (input : Point Nat) (scalar : Nat) (valid : Valid input scalar) :
    ∃ output, run input scalar = some output ∧ P256TableRaw.IntegerBound output ∧
      output = P256ScalarRaw.runIntegers input (unpack scalar) ∧ pack (unpack scalar) = scalar := by
  obtain ⟨output, done, bounds, exactRaw⟩ := P256ScalarRaw.complete_source_return (wordsOf input) (unpack scalar) (words_bounded input)
  rw [packed_input input valid.1] at exactRaw
  refine ⟨P256RawPointOps.packed output, ?_, packed_bound output bounds, exactRaw,
    pack_unpack scalar (radix_four.symm ▸ valid.2)⟩
  simp [run, show P256TableRaw.IntegerBound input ∧ scalar < P256CarryFault.limbModulus from valid, done]

theorem rejected_result (input : Point Nat) (scalar : Nat) (invalid : ¬ Valid input scalar) : run input scalar = none := by
  simp only [run, Valid] at invalid ⊢
  simp only [invalid, ↓reduceIte]

theorem rejection_exact (input : Point Nat) (scalar : Nat) : run input scalar = none ↔ ¬ Valid input scalar := by
  constructor
  · intro rejected valid
    obtain ⟨output, accepted, _⟩ := accepted_result input scalar valid
    rw [accepted] at rejected
    cases rejected
  · exact rejected_result input scalar

end Cryptopals.P256ScalarComplete
