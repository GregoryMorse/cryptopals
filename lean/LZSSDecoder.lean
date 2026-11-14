import LZSSProgram

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.LZSS

/-- Read from the growing output on every iteration, including when a
match overlaps bytes just emitted by this very copy. -/
def copyBack (output : List Byte) (distance : Nat) : Nat → List Byte
  | 0 => output
  | count + 1 => copyBack (output ++ [byteAt output (output.length - distance)]) distance count

def decodeToken (output : List Byte) : Token → Option (List Byte)
  | .literal value => some (output ++ [value])
  | .backref length distance =>
      if 3 ≤ length ∧ 1 ≤ distance ∧ distance ≤ output.length
      then some (copyBack output distance length) else none

def decodeTokens (output : List Byte) : List Token → Option (List Byte)
  | [] => some output
  | token :: rest => (decodeToken output token).bind (fun next => decodeTokens next rest)

theorem byte_at_take (input : List Byte) (index offset : Nat) (earlier : offset < index) :
    byteAt (input.take index) offset = byteAt input offset := by
  simp only [byteAt, List.getElem?_take_of_lt earlier]

theorem take_append_byte (input : List Byte) (index : Nat) (within : index < input.length) :
    input.take index ++ [byteAt input index] = input.take (index + 1) := by
  simp only [byteAt, List.getElem?_eq_getElem within, Option.getD_some]
  exact (List.take_succ_eq_append_getElem within).symm

theorem copy_back_length (output : List Byte) (distance count : Nat) :
    (copyBack output distance count).length = output.length + count := by
  induction count generalizing output with
  | zero => simp [copyBack]
  | succ count ih => simp [copyBack, ih, Nat.add_assoc, Nat.add_comm]

theorem copy_back_prefix (input : List Byte) (index distance count : Nat)
    (positive : 1 ≤ distance) (available : distance ≤ index)
    (within : index + count ≤ input.length)
    (matched : PrefixMatch input (index - distance) index count) :
    copyBack (input.take index) distance count = input.take (index + count) := by
  induction count generalizing index with
  | zero => simp [copyBack]
  | succ count ih =>
      have current : index < input.length := by omega
      have prior : index - distance < index := by omega
      have first := matched 0 (by omega)
      simp only [Nat.add_zero] at first
      have shift : index + 1 - distance = index - distance + 1 := by omega
      have following : PrefixMatch input (index + 1 - distance) (index + 1) count := by
        intro offset small
        have equal := matched (offset + 1) (by omega)
        simpa only [shift, Nat.add_assoc, Nat.add_comm 1 offset] using equal
      simp only [copyBack, List.length_take_of_le (by omega : index ≤ input.length),
        byte_at_take input index (index - distance) prior, first, take_append_byte input index current]
      have tail := ih (index + 1) (by omega) (by omega) following
      simpa only [Nat.add_assoc, Nat.add_comm 1 count] using tail

theorem decode_match_rejected_iff (output : List Byte) (length distance : Nat) :
    decodeToken output (.backref length distance) = none ↔
      length < 3 ∨ distance = 0 ∨ output.length < distance := by
  simp only [decodeToken]
  by_cases valid : 3 ≤ length ∧ 1 ≤ distance ∧ distance ≤ output.length
  · rw [ite_eq_left valid]
    constructor
    · intro impossible
      cases impossible
    · intro impossible
      exfalso
      omega
  · rw [ite_eq_right valid]
    constructor
    · intro _
      omega
    · intro _
      rfl

theorem decode_token_prefix (input : List Byte) (index : Nat) (token : Token)
    (valid : TokenValid input index token) :
    decodeToken (input.take index) token = some (input.take (index + tokenCount token)) := by
  cases token with
  | literal value =>
      obtain ⟨within, same⟩ := valid
      simp only [decodeToken, tokenCount, same, take_append_byte input index within]
  | backref length distance =>
      change 3 ≤ length ∧ length ≤ 255 ∧ length ≤ input.length - index ∧
        1 ≤ distance ∧ distance ≤ 255 ∧ distance ≤ index ∧
        PrefixMatch input (index - distance) index length at valid
      obtain ⟨long, _, lengthBound, positive, _, available, matched⟩ := valid
      have within : index + length ≤ input.length := by omega
      have indexBound : index ≤ input.length := by omega
      have readable : distance ≤ (input.take index).length := by
        simpa only [List.length_take_of_le indexBound] using available
      simp only [decodeToken, tokenCount]
      rw [ite_eq_left (show 3 ≤ length ∧ 1 ≤ distance ∧
        distance ≤ (input.take index).length from ⟨long, positive, readable⟩)]
      rw [copy_back_prefix input index distance length positive available within matched]

theorem decode_loop_complete (input : List Byte) (fuel index : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) (within : index ≤ input.length)
    (enough : input.length - index ≤ fuel) :
    decodeTokens (input.take index) (compressLoop input fuel index cache) = some input := by
  induction fuel generalizing index cache with
  | zero =>
      have endIndex : index = input.length := by omega
      simp [compressLoop, decodeTokens, endIndex]
  | succ fuel ih =>
      by_cases remaining : index < input.length
      · have valid := selected_step_valid input index cache exactCache remaining
        have positive := consumed_positive (bestMatch input index cache)
        have nextWithin : index + consumed (bestMatch input index cache) ≤ input.length := by omega
        have nextEnough : input.length - (index + consumed (bestMatch input index cache)) ≤ fuel := by omega
        have step := decode_token_prefix input index (emitToken input index (bestMatch input index cache)) valid.1
        simp only [emitted_count] at step
        simp only [compressLoop, remaining, ite_true, decodeTokens, step, Option.bind_some]
        exact ih (index + consumed (bestMatch input index cache))
          (cacheRange input cache index (consumed (bestMatch input index cache)))
          (cache_range_exact input index _ cache exactCache) nextWithin nextEnough
      · have endIndex : index = input.length := by omega
        simp [compressLoop, decodeTokens, endIndex]

theorem generated_tokens_lossless (input : List Byte) :
    decodeTokens [] (tokens input) = some input := by
  simpa only [tokens, List.take_zero] using
    decode_loop_complete input input.length 0 emptyCache (empty_cache_exact input) (by omega) (by omega)

end Cryptopals.LZSS
