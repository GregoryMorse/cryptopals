import Solution1_2

namespace Cryptopals.FixedXor

/-- The finite hexadecimal alphabet is an exact inverse of the digit parser
    on its sixteen valid indices. This is kernel-checked over `Fin 16`. -/
private theorem digit_roundtrip_fin :
    ∀ n : Fin 16, Cryptopals.hexDigit (digit n.val) = some n.val := by decide

theorem digit_roundtrip (n : Nat) (hn : n < 16) :
    Cryptopals.hexDigit (digit n) = some n :=
  digit_roundtrip_fin ⟨n, hn⟩

theorem decode_encoded_chars (data : List Byte) :
    Cryptopals.decodeHex
      (data.flatMap fun b => [digit (b.toNat / 16), digit (b.toNat % 16)]) =
      some (data.map BitVec.toNat) := by
  induction data with
  | nil => rfl
  | cons b rest ih =>
      have hb : b.toNat < 256 := b.isLt
      have hhi : b.toNat / 16 < 16 := by omega
      have hlo : b.toNat % 16 < 16 := by omega
      simp only [List.flatMap_cons, List.map_cons, List.cons_append]
      simp [Cryptopals.decodeHex, digit_roundtrip _ hhi,
        digit_roundtrip _ hlo, ih]
      omega

/-- Every byte list survives the complete manual hex format/parse boundary. -/
theorem decode_encode (data : List Byte) : decode (encode data) = some data := by
  have byte_roundtrip (b : Byte) : BitVec.ofNat 8 b.toNat = b := by
    simp
  simp [decode, encode, decode_encoded_chars, List.map_map,
    Function.comp_def, byte_roundtrip]

end Cryptopals.FixedXor
