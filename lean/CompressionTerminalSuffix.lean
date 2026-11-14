import CompressionPrefixTransport

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionTerminalSuffix

open LZSS CompressionPrefixBarrier CompressionPrefixTransport

theorem loop_at_end (input : List Byte) (fuel index : Nat) (cache : Cache) (ended : input.length ≤ index) :
    compressLoop input fuel index cache = [] := by
  cases fuel <;> simp [compressLoop, show ¬index < input.length from by omega]

theorem loop_one_remaining (input : List Byte) (fuel index : Nat) (cache : Cache)
    (last : index + 1 = input.length) (enough : 0 < fuel) :
    (compressLoop input fuel index cache).length = 1 := by
  cases fuel with
  | zero => omega
  | succ fuel =>
      have within : index < input.length := by omega
      have short : ¬index + 3 ≤ input.length := by omega
      simp only [compressLoop, within, ite_true, bestMatch, short, ite_false, noMatch,
        consumed, show ¬3 ≤ 0 from by decide, emitToken, List.length_cons]
      rw [loop_at_end input fuel (index + 1) _ (by omega)]
      rfl

theorem singleton_source_best (input : List Byte) (source index : Nat) (cache : Cache)
    (room : index + 3 ≤ input.length) (exactCache : CacheExact input index cache)
    (single : positionsBefore input index (triple input index) = [source])
    (near : index - source ≤ 255) : bestMatch input index cache = matchAt input source index := by
  have long := (match_length_bounds input source index room).1
  have positive : 0 < matchLength input source index := by omega
  simp only [bestMatch, room, ite_true, exactCache (triple input index), single, scanStarts, near,
    noMatch, matchAt, positive]

theorem full_match_length (input : List Byte) (source index : Nat)
    (room : index + 3 ≤ input.length) (small : input.length - index ≤ 255)
    (copied : PrefixMatch input source index (input.length - index)) :
    matchLength input source index = input.length - index := by
  have upper := (match_length_bounds input source index room).2.2
  have lower := match_length_maximal input source index _ room
    (show input.length - index ≤ matchLimit input index from by unfold matchLimit; omega) copied
  omega

theorem mismatch_last_length (input : List Byte) (source index : Nat)
    (room : index + 4 ≤ input.length) (small : input.length - index ≤ 255)
    (copied : PrefixMatch input source index (input.length - index - 1))
    (different : byteAt input (source + (input.length - index - 1)) ≠
      byteAt input (index + (input.length - index - 1))) :
    matchLength input source index = input.length - index - 1 := by
  have room3 : index + 3 ≤ input.length := by omega
  have bounds := match_length_bounds input source index room3
  have key := matched_triple input source index (input.length - index - 1) (by omega) copied
  have lower := match_length_maximal input source index _ room3
    (show input.length - index - 1 ≤ matchLimit input index from by unfold matchLimit; omega) copied
  by_cases upper : matchLength input source index ≤ input.length - index - 1
  · omega
  · have full : matchLength input source index = input.length - index := by omega
    have all := match_length_prefix input source index key
    rw [full] at all
    exact False.elim (different (all (input.length - index - 1) (by omega)))

theorem full_tail_token_count (input : List Byte) (source index fuel : Nat) (cache : Cache)
    (room : index + 3 ≤ input.length) (small : input.length - index ≤ 255)
    (exactCache : CacheExact input index cache)
    (single : positionsBefore input index (triple input index) = [source])
    (near : index - source ≤ 255) (copied : PrefixMatch input source index (input.length - index))
    (enough : input.length - index ≤ fuel) : (compressLoop input fuel index cache).length = 1 := by
  have length := full_match_length input source index room small copied
  have chosen := singleton_source_best input source index cache room exactCache single near
  have within : index < input.length := by omega
  have long : 3 ≤ input.length - index := by omega
  cases fuel with
  | zero => omega
  | succ fuel =>
      simp only [compressLoop, within, ite_true, chosen, matchAt, length, consumed, long, List.length_cons]
      rw [loop_at_end input fuel (index + (input.length - index)) _ (by omega)]
      rfl

theorem wrong_tail_token_count (input : List Byte) (source index fuel : Nat) (cache : Cache)
    (room : index + 4 ≤ input.length) (small : input.length - index ≤ 255)
    (exactCache : CacheExact input index cache)
    (single : positionsBefore input index (triple input index) = [source])
    (near : index - source ≤ 255) (copied : PrefixMatch input source index (input.length - index - 1))
    (different : byteAt input (source + (input.length - index - 1)) ≠
      byteAt input (index + (input.length - index - 1)))
    (enough : input.length - index ≤ fuel) : (compressLoop input fuel index cache).length = 2 := by
  have room3 : index + 3 ≤ input.length := by omega
  have length := mismatch_last_length input source index room small copied different
  have chosen := singleton_source_best input source index cache room3 exactCache single near
  have within : index < input.length := by omega
  have long : 3 ≤ input.length - index - 1 := by omega
  cases fuel with
  | zero => omega
  | succ fuel =>
      simp only [compressLoop, within, ite_true, chosen, matchAt, length, consumed, long, List.length_cons]
      rw [loop_one_remaining input fuel (index + (input.length - index - 1)) _ (by omega) (by omega)]

end Cryptopals.CompressionTerminalSuffix
