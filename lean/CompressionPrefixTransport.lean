import CompressionPrefixBarrier

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionPrefixTransport

open LZSS CompressionPrefixBarrier

/-- Transport a suffix token-count relation through the actual complete
greedy prefix, including every possible tokenization of that prefix. -/
theorem lift_tail_count (left right : List Byte) (boundary extra : Nat)
    (leftBarrier : Barrier left boundary) (rightBarrier : Barrier right boundary)
    (sameLength : left.length = right.length) (same : SameBefore left right (boundary + 2))
    (tail : ∀ fuel leftCache rightCache, CacheExact left boundary leftCache →
      CacheExact right boundary rightCache → left.length - boundary ≤ fuel →
      (compressLoop left fuel boundary leftCache).length + extra =
        (compressLoop right fuel boundary rightCache).length)
    (fuel index : Nat) (leftCache rightCache : Cache)
    (within : index ≤ boundary) (leftExact : CacheExact left index leftCache)
    (rightExact : CacheExact right index rightCache) (enough : left.length - index ≤ fuel) :
    (compressLoop left fuel index leftCache).length + extra =
      (compressLoop right fuel index rightCache).length := by
  induction fuel generalizing index leftCache rightCache with
  | zero => have room := leftBarrier.2.1; omega
  | succ fuel ih =>
      by_cases before : index < boundary
      · have leftRoom : index < left.length := by have room := leftBarrier.2.1; omega
        have rightRoom : index < right.length := by omega
        have choice := best_before_barrier_same left right boundary index leftCache rightCache
          leftBarrier rightBarrier sameLength same before leftExact rightExact
        let count := consumed (bestMatch left index leftCache)
        have progress : 0 < count := consumed_positive _
        have bounded : index + count ≤ boundary :=
          consumed_cannot_cross left boundary index leftCache leftBarrier before leftExact
        have remainder : left.length - (index + count) ≤ fuel := by omega
        have next := ih (index + count)
          (cacheRange left leftCache index count) (cacheRange right rightCache index count) bounded
          (cache_range_exact left index count leftCache leftExact)
          (cache_range_exact right index count rightCache rightExact) remainder
        simp only [compressLoop, leftRoom, rightRoom, ite_true, List.length_cons]
        rw [← choice]
        change (compressLoop left fuel (index + count) (cacheRange left leftCache index count)).length + 1 + extra =
          (compressLoop right fuel (index + count) (cacheRange right rightCache index count)).length + 1
        omega
      · have atBoundary : index = boundary := by omega
        subst index
        exact tail (fuel + 1) leftCache rightCache leftExact rightExact enough

theorem original_token_count (left right : List Byte) (boundary extra : Nat)
    (leftBarrier : Barrier left boundary) (rightBarrier : Barrier right boundary)
    (sameLength : left.length = right.length) (same : SameBefore left right (boundary + 2))
    (tail : ∀ fuel leftCache rightCache, CacheExact left boundary leftCache →
      CacheExact right boundary rightCache → left.length - boundary ≤ fuel →
      (compressLoop left fuel boundary leftCache).length + extra =
        (compressLoop right fuel boundary rightCache).length) :
    (tokens left).length + extra = (tokens right).length := by
  have transported := lift_tail_count left right boundary extra leftBarrier rightBarrier sameLength same tail
    left.length 0 emptyCache emptyCache (by omega) (empty_cache_exact left) (empty_cache_exact right) (by omega)
  simpa only [tokens, sameLength] using transported

theorem original_byte_count (left right : List Byte) (boundary extra : Nat)
    (leftBarrier : Barrier left boundary) (rightBarrier : Barrier right boundary)
    (sameLength : left.length = right.length) (same : SameBefore left right (boundary + 2))
    (tail : ∀ fuel leftCache rightCache, CacheExact left boundary leftCache →
      CacheExact right boundary rightCache → left.length - boundary ≤ fuel →
      (compressLoop left fuel boundary leftCache).length + extra =
        (compressLoop right fuel boundary rightCache).length) :
    (compress left).length + 2 * extra = (compress right).length := by
  have counts := original_token_count left right boundary extra leftBarrier rightBarrier sameLength same tail
  simp only [actual_compressed_length]
  omega

end Cryptopals.CompressionPrefixTransport
