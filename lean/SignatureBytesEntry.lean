import SignatureWindowEntry

set_option autoImplicit false
set_option maxRecDepth 10000
set_option exponentiation.threshold 1024

namespace Cryptopals.SignatureBytesEntry
open FixedXor ModularArithmetic SignatureForgery SignatureWindowEntry

theorem decode_fixed_bytes (width value : Nat) (inside : value < 256^width) :
    SRP.decodeInteger (RSAEntry.fixedBytes width value) = value := by
  induction width generalizing value with
  | zero =>
    have zero : value = 0 := by simpa using inside
    subst value
    rfl
  | succ width ih =>
    have divided : value / 256 < 256^width :=
      (Nat.div_lt_iff_lt_mul (by decide : 0 < 256)).mpr (by simpa only [pow_succ] using inside)
    rw [RSAEntry.fixedBytes, SRP.decodeInteger_append_digit, ih (value / 256) divided]
    simp only [BitVec.toNat_ofNat]
    change 256 * (value / 256) + value % 256 = value
    omega

theorem window_byte_prefix (header : List Byte) (tailWidth value : Nat)
    (window : PrefixWindow (SRP.decodeInteger header) (256^tailWidth) value) :
    ∃ suffix : List Byte, suffix.length = tailWidth ∧
      RSAEntry.fixedBytes (header.length + tailWidth) value = header ++ suffix := by
  let remainder := value - SRP.decodeInteger header * 256^tailWidth
  have small : remainder < 256^tailWidth := by
    have upper := window.2
    have positive : 0 < (256 : Nat)^tailWidth := Nat.pow_pos (by decide)
    rw [Nat.add_mul, Nat.one_mul] at upper
    dsimp only [remainder]
    omega
  have decomposition : SRP.decodeInteger header * 256^tailWidth + remainder = value := by
    dsimp only [remainder]
    have lower := window.1
    omega
  let suffix := RSAEntry.fixedBytes tailWidth remainder
  refine ⟨suffix, RSAEntry.fixed_bytes_length tailWidth remainder, ?_⟩
  have decoded : SRP.decodeInteger (header ++ suffix) = value := by
    rw [decode_append, RSAEntry.fixed_bytes_length, decode_fixed_bytes tailWidth remainder small, decomposition]
  have exactBytes := RSAEntry.fixed_bytes_decode (header ++ suffix)
  rw [List.length_append, RSAEntry.fixed_bytes_length, decoded] at exactBytes
  exact exactBytes

theorem returned_manual_byte_prefix (header : List Byte) (tailWidth modulus root : Nat)
    (found : construct (SRP.decodeInteger header) (256^tailWidth) modulus = some root) :
    ∃ suffix : List Byte, suffix.length = tailWidth ∧
      RSAEntry.fixedBytes (header.length + tailWidth) (powMod root 3 modulus) = header ++ suffix := by
  rw [powMod_eq]
  exact window_byte_prefix header tailWidth (root^3 % modulus)
    (returned_window (SRP.decodeInteger header) (256^tailWidth) modulus root found).2

def Bad42 (header : List Byte) (tailWidth modulus : Nat) : Prop :=
  construct (SRP.decodeInteger header) (256^tailWidth) modulus = none ∨
  ∃ root, construct (SRP.decodeInteger header) (256^tailWidth) modulus = some root ∧
    ¬∃ suffix : List Byte, suffix.length = tailWidth ∧
      RSAEntry.fixedBytes (header.length + tailWidth) (powMod root 3 modulus) = header ++ suffix

theorem no_bad_42 (header : List Byte) (tailWidth modulus bound : Nat)
    (fits : SRP.decodeInteger header * 256^tailWidth ≤ bound^3)
    (slack : 3 * bound^2 < 256^tailWidth)
    (noWrap : (SRP.decodeInteger header + 1) * 256^tailWidth ≤ modulus) :
    ¬Bad42 header tailWidth modulus := by
  rintro (absent | ⟨root, found, wrong⟩)
  · rw [construct_complete _ _ _ bound fits slack noWrap] at absent
    contradiction
  · exact wrong (returned_manual_byte_prefix header tailWidth modulus root found)

theorem no_bad_1024 (tail : List Byte) (width : tail.length = 37) (modulus : Nat)
    (fullWidth : 2^1023 ≤ modulus) : ¬Bad42 ([0, 1] ++ tail) 89 modulus := by
  have scale : (256 : Nat)^89 = 2^712 := by norm_num
  have complete : construct (SRP.decodeInteger ([0, 1] ++ tail)) (256^89) modulus =
      some (IntegerNewtonRoot.ceiling (SRP.decodeInteger ([0, 1] ++ tail) * 256^89) 3) := by
    simpa only [scale] using complete_1024_prefix tail width modulus fullWidth
  rintro (absent | ⟨root, found, wrong⟩)
  · rw [complete] at absent
    contradiction
  · exact wrong (returned_manual_byte_prefix ([0, 1] ++ tail) 89 modulus root found)

theorem returned_128_byte_prefix (tail : List Byte) (width : tail.length = 37) (modulus root : Nat)
    (found : construct (SRP.decodeInteger ([0, 1] ++ tail)) (256^89) modulus = some root) :
    ∃ suffix : List Byte, suffix.length = 89 ∧
      RSAEntry.fixedBytes 128 (powMod root 3 modulus) = ([0, 1] ++ tail) ++ suffix := by
  have prefixResult := returned_manual_byte_prefix ([0, 1] ++ tail) 89 modulus root found
  simpa only [List.length_append, List.length_cons, List.length_nil, width, Nat.reduceAdd] using prefixResult

end Cryptopals.SignatureBytesEntry
