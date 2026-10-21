import Solution7_51
import Solution2_10
import Solution2_9

namespace Cryptopals.CompressionOracle

abbrev Byte := BitVec 8

inductive Token where
  | literal (value : Byte)
  | backref (length distance : Nat)

def encodeToken : Token → List Byte
  | .literal value => [0, value]
  | .backref length distance => [BitVec.ofNat 8 length, BitVec.ofNat 8 distance]

def encodeTokens : List Token → List Byte
  | [] => []
  | token :: rest => encodeToken token ++ encodeTokens rest

def literalRun (count : Nat) : List Token := List.replicate count (.literal 0)

theorem encoded_token_length (token : Token) : (encodeToken token).length = 2 := by
  cases token <;> rfl

theorem valid_backref_fields (length distance : Nat)
    (fitsLength : length ≤ 255) (fitsDistance : distance ≤ 255) :
    (encodeToken (.backref length distance)).map BitVec.toNat =
      [length, distance] := by
  simp [encodeToken, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega : length < 256),
    Nat.mod_eq_of_lt (by omega : distance < 256)]

theorem encoded_length (tokens : List Token) :
    (encodeTokens tokens).length = 2 * tokens.length := by
  induction tokens with
  | nil => rfl
  | cons token rest ih =>
      simp [encodeTokens, encoded_token_length, ih]
      omega

/-- Replacing a run of L literal tokens by one valid match saves exactly
    2(L-1) bytes in the handwritten codec, regardless of surrounding tokens. -/
theorem match_saves_bytes (before after : List Token) (length distance : Nat)
    (validLength : 3 ≤ length) :
    (encodeTokens (before ++ literalRun length ++ after)).length =
      (encodeTokens (before ++ [.backref length distance] ++ after)).length +
        2 * (length - 1) := by
  simp only [encoded_length, List.length_append, literalRun, List.length_replicate,
    List.length_singleton]
  omega

def otpEncrypt : List Byte → List Byte → List Byte
  | left :: leftRest, right :: rightRest =>
      (left ^^^ right) :: otpEncrypt leftRest rightRest
  | _, _ => []

theorem otp_preserves_length (plaintext pad : List Byte)
    (equalLength : plaintext.length = pad.length) :
    (otpEncrypt plaintext pad).length = plaintext.length := by
  induction plaintext generalizing pad with
  | nil => simp [otpEncrypt]
  | cons first rest ih =>
      cases pad with
      | nil => simp at equalLength
      | cons value tail =>
          simp only [List.length_cons] at equalLength
          simp [otpEncrypt, ih tail (Nat.add_right_cancel equalLength)]

theorem aes_cbc_preserves_block_count (key iv : Cryptopals.CBC.Block)
    (blocks : List Cryptopals.CBC.Block) :
    (Cryptopals.CBC.encrypt key iv blocks).length = blocks.length :=
  Cryptopals.CBC.encrypt_length key iv blocks

theorem cbc_padding_exact_length (compressed : List Byte) :
    (Cryptopals.PKCS7.padded 16 compressed).length =
      paddedLength compressed.length := by
  rw [Cryptopals.PKCS7.padded_length]
  unfold Cryptopals.PKCS7.paddingCount paddedLength
  have remainder := Nat.mod_lt compressed.length (by decide : 0 < 16)
  have division := Nat.div_add_mod compressed.length 16
  omega

/-- The 65 available alignment lengths include a CBC boundary witness for
    every compressed length, even when two bytes rather than one are saved. -/
theorem sweep_contains_boundary (compressedLength : Nat) :
    ∃ alignment ∈ List.range 65, (compressedLength + alignment) % 16 = 15 := by
  obtain ⟨alignment, small, boundary⟩ :=
    every_residue_has_boundary_alignment compressedLength
  exact ⟨alignment, by simp [List.mem_range]; omega, boundary⟩

theorem two_byte_gain_visible (blocks : Nat) :
    paddedLength (blocks * 16 + 15) = (blocks + 1) * 16 ∧
    paddedLength (blocks * 16 + 17) = (blocks + 2) * 16 := by
  unfold paddedLength
  omega

end Cryptopals.CompressionOracle
