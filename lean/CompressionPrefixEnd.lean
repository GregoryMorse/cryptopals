import CompressionPrefixBarrier
import CompressionTerminalSuffix
import LZSSInterfaces

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionPrefixEnd

open LZSS CompressionPrefixBarrier

/-- Match lengths agree with the completed shorter prefix. The full input
has a structural barrier; the shorter input stops at its own end. -/
theorem match_length_to_end (long short : List Byte) (boundary start index : Nat)
    (barrier : Barrier long boundary) (shortLength : short.length = boundary)
    (same : SameBefore long short boundary) (room : index + 3 ≤ boundary)
    (prior : start < index) (near : index - start ≤ 255)
    (key : triple long start = triple long index) :
    matchLength long start index = matchLength short start index := by
  have longRoom : index + 3 ≤ long.length := by have := barrier.2.1; omega
  have shortRoom : index + 3 ≤ short.length := by omega
  have earlier : index < boundary := by omega
  have startSame := triple_same long short boundary start same (by omega)
  have indexSame := triple_same long short boundary index same (by omega)
  have shortKey : triple short start = triple short index := startSame.symm.trans (key.trans indexSame)
  have longValid := match_at_valid long start index longRoom prior near key
  have longBound := match_cannot_cross long boundary index _ barrier earlier longValid
  change index + matchLength long start index ≤ boundary at longBound
  have longLimits := match_length_bounds long start index longRoom
  have shortLimits := match_length_bounds short start index shortRoom
  have forward := prefix_match_transport long short boundary start index _ same (by omega) (by omega)
    (match_length_prefix long start index key)
  have reverseSame : SameBefore short long boundary := fun index within => (same index within).symm
  have backward := prefix_match_transport short long boundary start index _ reverseSame (by omega) (by omega)
    (match_length_prefix short start index shortKey)
  have longFits : matchLength long start index ≤ matchLimit short index := by unfold matchLimit; omega
  have shortFits : matchLength short start index ≤ matchLimit long index := by
    have full := barrier.2.1
    unfold matchLimit
    omega
  exact Nat.le_antisymm
    (match_length_maximal short start index _ shortRoom longFits forward)
    (match_length_maximal long start index _ longRoom shortFits backward)

theorem lookup_before_end (long short : List Byte) (boundary index : Nat) (longCache shortCache : Cache)
    (longLength : boundary ≤ long.length) (shortLength : short.length = boundary)
    (same : SameBefore long short boundary) (room : index + 3 ≤ boundary)
    (longExact : CacheExact long index longCache) (shortExact : CacheExact short index shortCache) :
    longCache (triple long index) = shortCache (triple short index) := by
  rw [longExact, shortExact]
  unfold positionsBefore
  apply List.filter_congr
  intro start member
  have prior : start < index := List.mem_range.mp member
  have startSame := triple_same long short boundary start same (by omega)
  have indexSame := triple_same long short boundary index same (by omega)
  have longFits : start + 3 ≤ long.length := by omega
  have shortFits : start + 3 ≤ short.length := by omega
  simp only [longFits, shortFits, startSame, indexSame]

theorem best_before_end_same (long short : List Byte) (boundary index : Nat) (longCache shortCache : Cache)
    (barrier : Barrier long boundary) (shortLength : short.length = boundary)
    (same : SameBefore long short boundary) (earlier : index < boundary)
    (longExact : CacheExact long index longCache) (shortExact : CacheExact short index shortCache) :
    bestMatch long index longCache = bestMatch short index shortCache := by
  by_cases room : index + 3 ≤ boundary
  · have longRoom : index + 3 ≤ long.length := by have := barrier.2.1; omega
    have shortRoom : index + 3 ≤ short.length := by omega
    have lookup := lookup_before_end long short boundary index longCache shortCache (by have := barrier.2.1; omega)
      shortLength same room longExact shortExact
    have pointwise : ∀ start ∈ longCache (triple long index), index - start ≤ 255 →
        matchAt long start index = matchAt short start index := by
      intro start member near
      have known := (cache_complete long index start longCache longExact).mp member
      have lengths := match_length_to_end long short boundary start index barrier shortLength same room
        known.1 near known.2.2
      simp only [matchAt, lengths]
    simp only [bestMatch, longRoom, shortRoom, ite_true, scan_eq_choose]
    rw [← lookup, candidates_same long short index _ pointwise]
  · have shortNoRoom : ¬index + 3 ≤ short.length := by omega
    have shortEmpty : bestMatch short index shortCache = noMatch := by simp [bestMatch, shortNoRoom]
    rw [shortEmpty]
    rcases best_valid_or_zero long index longCache longExact with empty | valid
    · exact empty
    · have bounded := match_cannot_cross long boundary index _ barrier earlier valid
      have atLeast := valid.1
      omega

theorem cache_exact_unique (input : List Byte) (index : Nat) (left right : Cache)
    (leftExact : CacheExact input index left) (rightExact : CacheExact input index right) : left = right := by
  funext key
  rw [leftExact key, rightExact key]

/-- Factor the prefix count without assuming a prefix tokenization. The
full suffix count is an independently proved contract. -/
theorem factor_loop_count (long short : List Byte) (boundary tailCount : Nat)
    (barrier : Barrier long boundary) (shortLength : short.length = boundary)
    (same : SameBefore long short boundary)
    (tail : ∀ fuel cache, CacheExact long boundary cache → long.length - boundary ≤ fuel →
      (compressLoop long fuel boundary cache).length = tailCount)
    (fuel index : Nat) (longCache shortCache : Cache) (within : index ≤ boundary)
    (longExact : CacheExact long index longCache) (shortExact : CacheExact short index shortCache)
    (enough : long.length - index ≤ fuel) :
    (compressLoop long fuel index longCache).length =
      (compressLoop short fuel index shortCache).length + tailCount := by
  induction fuel generalizing index longCache shortCache with
  | zero => have room := barrier.2.1; omega
  | succ fuel ih =>
      by_cases earlier : index < boundary
      · have longRoom : index < long.length := by have := barrier.2.1; omega
        have shortRoom : index < short.length := by omega
        have choice := best_before_end_same long short boundary index longCache shortCache
          barrier shortLength same earlier longExact shortExact
        let count := consumed (bestMatch long index longCache)
        have positive : 0 < count := consumed_positive _
        have bounded : index + count ≤ boundary :=
          consumed_cannot_cross long boundary index longCache barrier earlier longExact
        have next := ih (index + count) (cacheRange long longCache index count)
          (cacheRange short shortCache index count) bounded
          (cache_range_exact long index count longCache longExact)
          (cache_range_exact short index count shortCache shortExact) (by omega)
        simp only [compressLoop, longRoom, shortRoom, ite_true, List.length_cons]
        rw [← choice]
        change (compressLoop long fuel (index + count) (cacheRange long longCache index count)).length + 1 =
          (compressLoop short fuel (index + count) (cacheRange short shortCache index count)).length + 1 + tailCount
        omega
      · have atBoundary : index = boundary := by omega
        subst index
        rw [CompressionTerminalSuffix.loop_at_end short (fuel + 1) boundary shortCache (by omega)]
        simp only [List.length_nil, Nat.zero_add]
        exact tail (fuel + 1) longCache longExact enough

theorem factor_original_count (long short : List Byte) (boundary tailCount : Nat)
    (barrier : Barrier long boundary) (shortLength : short.length = boundary)
    (same : SameBefore long short boundary)
    (tail : ∀ fuel cache, CacheExact long boundary cache → long.length - boundary ≤ fuel →
      (compressLoop long fuel boundary cache).length = tailCount) :
    (compress long).length = (compress short).length + 2 * tailCount := by
  have factored := factor_loop_count long short boundary tailCount barrier shortLength same tail long.length 0
    emptyCache emptyCache (by omega) (empty_cache_exact long) (empty_cache_exact short) (by omega)
  have longEnough : short.length ≤ long.length := by have := barrier.2.1; omega
  have fuelSame := loop_fuel_independent short long.length short.length 0 emptyCache (empty_cache_exact short)
    (by omega) (by omega) (by omega)
  rw [fuelSame] at factored
  change (tokens long).length = (tokens short).length + tailCount at factored
  simp only [actual_compressed_length]
  omega

end Cryptopals.CompressionPrefixEnd
