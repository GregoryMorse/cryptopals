import LZSSDecoder

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.LZSS

def TokenFields : Token → Prop
  | .literal _ => True
  | .backref length distance =>
      3 ≤ length ∧ length ≤ 255 ∧ 1 ≤ distance ∧ distance ≤ 255

def AllFields (packets : List Token) : Prop := ∀ token ∈ packets, TokenFields token

theorem valid_token_fields (input : List Byte) (index : Nat) (token : Token)
    (valid : TokenValid input index token) : TokenFields token := by
  cases token with
  | literal => trivial
  | backref length distance =>
      exact ⟨valid.1, valid.2.1, valid.2.2.2.1, valid.2.2.2.2.1⟩

theorem loop_fields (input : List Byte) (fuel index : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) :
    AllFields (compressLoop input fuel index cache) := by
  induction fuel generalizing index cache with
  | zero => simp [AllFields, compressLoop]
  | succ fuel ih =>
      by_cases remaining : index < input.length
      · have valid := selected_step_valid input index cache exactCache remaining
        have head := valid_token_fields input index _ valid.1
        have tail := ih (index + consumed (bestMatch input index cache))
          (cacheRange input cache index (consumed (bestMatch input index cache)))
          (cache_range_exact input index _ cache exactCache)
        intro token member
        simp only [compressLoop, remaining, ite_true, List.mem_cons] at member
        rcases member with same | later
        · simpa only [same] using head
        · exact tail token later
      · simp [AllFields, compressLoop, remaining]

theorem generated_fields (input : List Byte) : AllFields (tokens input) :=
  loop_fields input input.length 0 emptyCache (empty_cache_exact input)

/-- Interpret each two-byte pair exactly as the native decoder: zero marks
a literal; every nonzero first byte denotes a match, validated on use. -/
def parseBytes : List Byte → Option (List Token)
  | [] => some []
  | [_] => none
  | length :: value :: rest => (parseBytes rest).map fun tail =>
      (if length.toNat = 0 then .literal value else .backref length.toNat value.toNat) :: tail

def decompress (encoded : List Byte) : Option (List Byte) :=
  if encoded.length % 2 = 0 then
    (parseBytes encoded).bind (fun packets => decodeTokens [] packets)
  else none

theorem parse_encoded_token (token : Token) (rest : List Byte) (fields : TokenFields token) :
    parseBytes (CompressionOracle.encodeToken token ++ rest) =
      (parseBytes rest).map (fun tail => token :: tail) := by
  cases token with
  | literal value => rfl
  | backref length distance =>
      obtain ⟨long, lengthBound, positive, distanceBound⟩ := fields
      have lengthValue : (BitVec.ofNat 8 length).toNat = length := by
        simp [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega : length < 256)]
      have distanceValue : (BitVec.ofNat 8 distance).toNat = distance := by
        simp [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega : distance < 256)]
      have nonzero : length ≠ 0 := by omega
      simp [CompressionOracle.encodeToken, parseBytes, lengthValue, distanceValue, nonzero]

theorem parse_encoded_tokens (packets : List Token) (fields : AllFields packets) :
    parseBytes (CompressionOracle.encodeTokens packets) = some packets := by
  induction packets with
  | nil => rfl
  | cons first rest ih =>
      have head := fields first (by simp)
      have tail : AllFields rest := fun token member => fields token (by simp [member])
      rw [CompressionOracle.encodeTokens, parse_encoded_token first _ head, ih tail]
      rfl

theorem odd_stream_rejected (encoded : List Byte) (odd : encoded.length % 2 ≠ 0) :
    decompress encoded = none := by simp [decompress, odd]

theorem invalid_packet_rejected (output : List Byte) (length distance : Byte)
    (nonliteral : length.toNat ≠ 0)
    (invalid : length.toNat < 3 ∨ distance.toNat = 0 ∨ output.length < distance.toNat) :
    (parseBytes [length, distance]).bind (decodeTokens output) = none := by
  have rejected := (decode_match_rejected_iff output length.toNat distance.toNat).mpr invalid
  simpa [parseBytes, nonliteral, decodeTokens] using rejected

theorem decompress_compress (input : List Byte) : decompress (compress input) = some input := by
  have even : (compress input).length % 2 = 0 := by rw [actual_compressed_length]; omega
  unfold decompress
  rw [ite_eq_left even]
  change (parseBytes (CompressionOracle.encodeTokens (tokens input))).bind _ = some input
  rw [parse_encoded_tokens (tokens input) (generated_fields input)]
  exact generated_tokens_lossless input

theorem actual_otp_length (input pad : List Byte) (equalLength : pad.length = (compress input).length) :
    (CompressionOracle.otpEncrypt (compress input) pad).length = 2 * (tokens input).length := by
  rw [CompressionOracle.otp_preserves_length _ _ equalLength.symm, actual_compressed_length]

theorem actual_cbc_padding_length (input : List Byte) :
    (Cryptopals.PKCS7.padded 16 (compress input)).length =
      CompressionOracle.paddedLength (2 * (tokens input).length) := by
  rw [CompressionOracle.cbc_padding_exact_length, actual_compressed_length]

end Cryptopals.LZSS
