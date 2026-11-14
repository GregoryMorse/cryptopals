import LZSSSelection
import LZSSLength

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.LZSS

abbrev Token := CompressionOracle.Token

def bestMatch (input : List Byte) (index : Nat) (cache : Cache) : Match :=
  if index + 3 ≤ input.length then scanStarts input index noMatch (cache (triple input index))
  else noMatch

theorem cached_candidate_valid (input : List Byte) (index : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) (room : index + 3 ≤ input.length)
    (found : Match) (present : found ∈ candidates input index (cache (triple input index))) :
    MatchValid input index found := by
  obtain ⟨start, member, near, same⟩ := (candidate_origin _ _ _ _).mp present
  obtain ⟨earlier, _, tripleSame⟩ := (cache_complete input index start cache exactCache).mp member
  rw [same]
  exact match_at_valid input start index room earlier near tripleSame

theorem best_valid_or_zero (input : List Byte) (index : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) :
    bestMatch input index cache = noMatch ∨ MatchValid input index (bestMatch input index cache) := by
  by_cases room : index + 3 ≤ input.length
  · simp only [bestMatch, room, ite_true, scan_eq_choose]
    rcases choose_origin noMatch (candidates input index (cache (triple input index))) with empty | found
    · exact Or.inl empty
    · exact Or.inr (cached_candidate_valid input index cache exactCache room _ found)
  · exact Or.inl (by simp [bestMatch, room])

theorem full_enumeration_scan (input : List Byte) (index : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) :
    scanStarts input index noMatch (cache (triple input index)) =
      choose noMatch (candidates input index (positionsBefore input index (triple input index))) := by
  rw [exactCache, scan_eq_choose]

theorem matched_triple (input : List Byte) (start index length : Nat)
    (long : 3 ≤ length) (matched : PrefixMatch input start index length) :
    triple input start = triple input index := by
  have first := matched 0 (by omega)
  have second := matched 1 (by omega)
  have third := matched 2 (by omega)
  simp only [Nat.add_zero] at first
  exact Prod.ext first (Prod.ext second third)

theorem best_longest_match (input : List Byte) (index start length : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) (earlier : start < index)
    (near : index - start ≤ 255) (long : 3 ≤ length)
    (bounded : length ≤ matchLimit input index) (matched : PrefixMatch input start index length) :
    length ≤ (bestMatch input index cache).length := by
  have room : index + 3 ≤ input.length := by unfold matchLimit at bounded; omega
  have tripleSame := matched_triple input start index length long matched
  have present : start ∈ cache (triple input index) :=
    (cache_complete input index start cache exactCache).mpr ⟨earlier, by omega, tripleSame⟩
  have member : matchAt input start index ∈ candidates input index (cache (triple input index)) :=
    (candidate_origin _ _ _ _).mpr ⟨start, present, near, rfl⟩
  have dominates := choose_dominates noMatch (matchAt input start index) _ member
  have maximal := match_length_maximal input start index length room bounded matched
  simpa only [bestMatch, room, ite_true, scan_eq_choose] using Nat.le_trans maximal dominates

theorem best_first_maximum (input : List Byte) (index : Nat) (cache : Cache)
    (winner : Match) (before after : List Match) (room : index + 3 ≤ input.length)
    (ordered : candidates input index (cache (triple input index)) = before ++ winner :: after)
    (positive : 0 < winner.length)
    (earlier : ∀ candidate ∈ before, candidate.length < winner.length)
    (later : ∀ candidate ∈ after, candidate.length ≤ winner.length) :
    bestMatch input index cache = winner := by
  simp only [bestMatch, room, ite_true, scan_eq_choose, ordered]
  exact choose_first_maximum noMatch winner before after positive earlier later

def consumed (found : Match) : Nat := if 3 ≤ found.length then found.length else 1

def emitToken (input : List Byte) (index : Nat) (found : Match) : Token :=
  if 3 ≤ found.length then .backref found.length found.distance else .literal (byteAt input index)

def tokenCount : Token → Nat
  | .literal _ => 1
  | .backref length _ => length

def TokenValid (input : List Byte) (index : Nat) : Token → Prop
  | .literal value => index < input.length ∧ value = byteAt input index
  | .backref length distance => MatchValid input index ⟨length, distance⟩

theorem consumed_positive (found : Match) : 0 < consumed found := by
  unfold consumed
  split <;> omega

theorem emitted_count (input : List Byte) (index : Nat) (found : Match) :
    tokenCount (emitToken input index found) = consumed found := by
  unfold emitToken consumed
  split <;> rfl

theorem selected_step_valid (input : List Byte) (index : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) (remaining : index < input.length) :
    TokenValid input index (emitToken input index (bestMatch input index cache)) ∧
      consumed (bestMatch input index cache) ≤ input.length - index := by
  rcases best_valid_or_zero input index cache exactCache with empty | valid
  · simp only [empty, noMatch, consumed, emitToken, show ¬3 ≤ 0 from by omega, ite_false, TokenValid]
    exact ⟨⟨remaining, trivial⟩, by omega⟩
  · have long := valid.1
    simp only [consumed, emitToken, long, ite_true, TokenValid]
    exact ⟨valid, valid.2.2.1⟩

/-- Fuel counts tokens, not consumed bytes. At least one byte is consumed at
each step, so input.length tokens suffice for the original entry. -/
def compressLoop (input : List Byte) : Nat → Nat → Cache → List Token
  | 0, _, _ => []
  | fuel + 1, index, cache => if index < input.length then
      let found := bestMatch input index cache
      let count := consumed found
      emitToken input index found ::
        compressLoop input fuel (index + count) (cacheRange input cache index count)
      else []

def tokens (input : List Byte) : List Token := compressLoop input input.length 0 emptyCache

def compress (input : List Byte) : List Byte := CompressionOracle.encodeTokens (tokens input)

theorem loop_consumes_remaining (input : List Byte) (fuel index : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) (within : index ≤ input.length)
    (enough : input.length - index ≤ fuel) :
    ((compressLoop input fuel index cache).map tokenCount).sum = input.length - index := by
  induction fuel generalizing index cache with
  | zero => simp [compressLoop]; omega
  | succ fuel ih =>
      by_cases remaining : index < input.length
      · have valid := selected_step_valid input index cache exactCache remaining
        have positive := consumed_positive (bestMatch input index cache)
        have nextWithin : index + consumed (bestMatch input index cache) ≤ input.length := by omega
        have nextEnough : input.length - (index + consumed (bestMatch input index cache)) ≤ fuel := by omega
        have tail := ih (index + consumed (bestMatch input index cache))
          (cacheRange input cache index (consumed (bestMatch input index cache)))
          (cache_range_exact input index _ cache exactCache) nextWithin nextEnough
        simp only [compressLoop, remaining, ite_true, List.map_cons, List.sum_cons, emitted_count, tail]
        omega
      · simp [compressLoop, remaining]
        omega

theorem complete_input_consumption (input : List Byte) :
    ((tokens input).map tokenCount).sum = input.length := by
  simpa only [tokens, Nat.sub_zero] using
    loop_consumes_remaining input input.length 0 emptyCache (empty_cache_exact input) (by omega) (by omega)

theorem loop_token_count (input : List Byte) (fuel index : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) (within : index ≤ input.length) :
    (compressLoop input fuel index cache).length ≤ input.length - index := by
  induction fuel generalizing index cache with
  | zero => simp [compressLoop]
  | succ fuel ih =>
      by_cases remaining : index < input.length
      · have valid := selected_step_valid input index cache exactCache remaining
        have positive := consumed_positive (bestMatch input index cache)
        have nextWithin : index + consumed (bestMatch input index cache) ≤ input.length := by omega
        have tail := ih (index + consumed (bestMatch input index cache))
          (cacheRange input cache index (consumed (bestMatch input index cache)))
          (cache_range_exact input index _ cache exactCache) nextWithin
        simp only [compressLoop, remaining, ite_true, List.length_cons]
        omega
      · simp [compressLoop, remaining]

theorem actual_compressed_length (input : List Byte) :
    (compress input).length = 2 * (tokens input).length :=
  CompressionOracle.encoded_length (tokens input)

theorem actual_compressed_length_bound (input : List Byte) :
    (compress input).length ≤ 2 * input.length := by
  rw [actual_compressed_length]
  have bounded := loop_token_count input input.length 0 emptyCache (empty_cache_exact input) (by omega)
  change (tokens input).length ≤ input.length - 0 at bounded
  omega

end Cryptopals.LZSS
