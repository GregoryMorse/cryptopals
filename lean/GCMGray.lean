import Mathlib.Data.Fintype.EquivFin

/-! Binary-reflected Gray code used to enumerate tweak-basis selections. -/
namespace Cryptopals.GCMGray

def encode {width : ℕ} (word : BitVec width) : BitVec width :=
  word ^^^ (word >>> 1)

theorem encode_xor {width : ℕ} (left right : BitVec width) :
    encode (left ^^^ right) = encode left ^^^ encode right := by
  unfold encode
  rw [BitVec.ushiftRight_xor_distrib]
  ac_rfl

theorem shift_fixed_point_zero {width : ℕ} (word : BitVec width)
    (fixed : word = word >>> 1) : word = 0 := by
  have numeric : word.toNat = word.toNat / 2 := by
    have equality := congrArg BitVec.toNat fixed
    simpa [BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow] using equality
  have zero : word.toNat = 0 := by omega
  apply BitVec.eq_of_toNat_eq
  simpa using zero

theorem encode_kernel_zero {width : ℕ} (word : BitVec width)
    (zero : encode word = 0) : word = 0 := by
  exact shift_fixed_point_zero word (BitVec.xor_eq_zero_iff.mp zero)

theorem encode_injective {width : ℕ} :
    Function.Injective (encode (width := width)) := by
  intro left right equal
  have difference : encode (left ^^^ right) = 0 := by
    rw [encode_xor, equal, BitVec.xor_self]
    rfl
  exact BitVec.xor_eq_zero_iff.mp (encode_kernel_zero _ difference)

theorem encode_surjective {width : ℕ} :
    Function.Surjective (encode (width := width)) := by
  have : Finite (BitVec width) :=
    Finite.of_injective (fun word : BitVec width => word.toFin)
      (fun _ _ equal => BitVec.eq_of_toFin_eq equal)
  exact Finite.injective_iff_surjective.mp encode_injective

theorem encode_zero {width : ℕ} : encode (0 : BitVec width) = 0 := by
  simp [encode]

theorem every_nonzero_selection_is_enumerated {width : ℕ}
    (choice : BitVec width) (nonzero : choice ≠ 0) :
    ∃ index : BitVec width, index ≠ 0 ∧ encode index = choice := by
  obtain ⟨index, covers⟩ := encode_surjective choice
  refine ⟨index, ?_, covers⟩
  intro zero
  rw [zero, encode_zero] at covers
  exact nonzero covers.symm

end Cryptopals.GCMGray
