import LZSSWire

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.LZSS

def packedKey (key : Triple) : Nat :=
  key.1.toNat * 65536 + key.2.1.toNat * 256 + key.2.2.toNat

def keyBytes (key : Triple) : List Byte := [key.1, key.2.1, key.2.2]

def shiftedKey (key : Triple) : Nat :=
  ((key.1.toNat <<< 16) ||| (key.2.1.toNat <<< 8)) ||| key.2.2.toNat

theorem shifted_key_eq_packed (key : Triple) : shiftedKey key = packedKey key := by
  have low : (key.2.1.toNat <<< 8) + key.2.2.toNat < 2 ^ 16 := by
    rw [Nat.shiftLeft_eq]
    have second := key.2.1.isLt
    have third := key.2.2.isLt
    omega
  unfold shiftedKey
  rw [Nat.or_assoc, ← Nat.shiftLeft_add_eq_or_of_lt key.2.2.isLt key.2.1.toNat,
    ← Nat.shiftLeft_add_eq_or_of_lt low key.1.toNat]
  simp [Nat.shiftLeft_eq, packedKey, Nat.add_assoc]

theorem packed_key_range (key : Triple) : packedKey key < 16777216 := by
  have a := key.1.isLt
  have b := key.2.1.isLt
  have c := key.2.2.isLt
  unfold packedKey
  omega

theorem packed_key_injective (left right : Triple) : packedKey left = packedKey right ↔ left = right := by
  constructor
  · intro same
    have a := left.1.isLt
    have b := left.2.1.isLt
    have c := left.2.2.isLt
    have d := right.1.isLt
    have e := right.2.1.isLt
    have f := right.2.2.isLt
    unfold packedKey at same
    apply Prod.ext
    · apply BitVec.eq_of_toNat_eq
      omega
    · apply Prod.ext
      · apply BitVec.eq_of_toNat_eq
        omega
      · apply BitVec.eq_of_toNat_eq
        omega
  · intro same
    rw [same]

theorem key_bytes_injective (left right : Triple) : keyBytes left = keyBytes right ↔ left = right := by
  simp only [keyBytes, List.cons.injEq, and_true]
  constructor
  · rintro ⟨first, second, third⟩
    exact Prod.ext first (Prod.ext second third)
  · intro same
    simp [same]

theorem shifted_key_injective (left right : Triple) : shiftedKey left = shiftedKey right ↔ left = right := by
  rw [shifted_key_eq_packed, shifted_key_eq_packed, packed_key_injective]

theorem triple_bytes_slice (input : List Byte) (index : Nat) (room : index + 3 ≤ input.length) :
    keyBytes (triple input index) = (input.drop index).take 3 := by
  induction index generalizing input with
  | zero =>
      cases input with
      | nil => simp at room
      | cons first rest =>
          cases rest with
          | nil => simp at room
          | cons second rest =>
              cases rest with
              | nil => simp at room
              | cons third rest => simp [keyBytes, triple, byteAt]
  | succ index ih =>
      cases input with
      | nil => simp at room
      | cons first rest =>
          have inner : index + 3 ≤ rest.length := by simp only [List.length_cons] at room; omega
          simpa [keyBytes, triple, byteAt, Nat.add_assoc] using ih rest inner

theorem short_suffix_literal (input : List Byte) (index : Nat) (cache : Cache)
    (short : input.length < index + 3) :
    emitToken input index (bestMatch input index cache) = .literal (byteAt input index) ∧
      consumed (bestMatch input index cache) = 1 := by
  have notRoom : ¬index + 3 ≤ input.length := by omega
  simp [bestMatch, notRoom, emitToken, consumed, noMatch]

theorem cache_oldest_first (input : List Byte) (index : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) (key : Triple) :
    (cache key).Pairwise (· < ·) := by
  rw [exactCache]
  exact List.Pairwise.sublist (positions_before_sublist input index key) List.pairwise_lt_range

/-- This is the native pair-at-a-time decode loop, with the same early
invalid-token return. The wire entry also checks even length up front. -/
def decodePairs (output : List Byte) : List Byte → Option (List Byte)
  | [] => some output
  | [_] => none
  | length :: value :: rest =>
      let token : Token := if length.toNat = 0 then .literal value
        else .backref length.toNat value.toNat
      (decodeToken output token).bind fun next => decodePairs next rest

theorem parsed_decode_eq_pairs (encoded output : List Byte) :
    (parseBytes encoded).bind (decodeTokens output) = decodePairs output encoded := by
  cases encoded with
  | nil => rfl
  | cons first rest =>
      cases rest with
      | nil => rfl
      | cons second rest =>
          let token : Token := if first.toNat = 0 then .literal second
            else .backref first.toNat second.toNat
          change ((parseBytes rest).map (fun tail => token :: tail)).bind (decodeTokens output) =
            (decodeToken output token).bind (fun next => decodePairs next rest)
          rw [Option.bind_map]
          change (parseBytes rest).bind (fun tail =>
            (decodeToken output token).bind (fun next => decodeTokens next tail)) = _
          cases step : decodeToken output token with
          | none => simp only [Option.bind_none]; cases parseBytes rest <;> rfl
          | some next =>
              simp only [Option.bind_some]
              exact parsed_decode_eq_pairs rest next
termination_by encoded.length
decreasing_by simp_wf; omega

theorem decompress_native_loop (encoded : List Byte) :
    decompress encoded = if encoded.length % 2 = 0 then decodePairs [] encoded else none := by
  simp only [decompress, parsed_decode_eq_pairs]

theorem invalid_pair_stops (output : List Byte) (length distance : Byte) (rest : List Byte)
    (nonliteral : length.toNat ≠ 0)
    (invalid : length.toNat < 3 ∨ distance.toNat = 0 ∨ output.length < distance.toNat) :
    decodePairs output (length :: distance :: rest) = none := by
  have rejected := (decode_match_rejected_iff output length.toNat distance.toNat).mpr invalid
  simp only [decodePairs, nonliteral, ite_false, rejected, Option.bind_none]

theorem native_compress_roundtrip (input : List Byte) : decodePairs [] (compress input) = some input := by
  have even : (compress input).length % 2 = 0 := by rw [actual_compressed_length]; omega
  have lossless := decompress_compress input
  rw [decompress_native_loop, ite_eq_left even] at lossless
  exact lossless

theorem loop_fuel_independent (input : List Byte) (firstFuel secondFuel index : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) (within : index ≤ input.length)
    (firstEnough : input.length - index ≤ firstFuel)
    (secondEnough : input.length - index ≤ secondFuel) :
    compressLoop input firstFuel index cache = compressLoop input secondFuel index cache := by
  induction firstFuel generalizing secondFuel index cache with
  | zero =>
      have endIndex : index = input.length := by omega
      cases secondFuel <;> simp [compressLoop, endIndex]
  | succ firstFuel ih =>
      by_cases remaining : index < input.length
      · cases secondFuel with
        | zero => omega
        | succ secondFuel =>
            have valid := selected_step_valid input index cache exactCache remaining
            have positive := consumed_positive (bestMatch input index cache)
            simp only [compressLoop, remaining, ite_true, List.cons.injEq, true_and]
            apply ih secondFuel (index + consumed (bestMatch input index cache))
              (cacheRange input cache index (consumed (bestMatch input index cache)))
              (cache_range_exact input index _ cache exactCache) <;> omega
      · cases secondFuel <;> simp [compressLoop, remaining]

end Cryptopals.LZSS
