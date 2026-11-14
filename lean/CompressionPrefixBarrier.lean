import LZSSProgram

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionPrefixBarrier

open LZSS

/-- Two fresh crossing triples force every parse that starts before the
boundary to stop at or before it. No tokenization is assumed. -/
def Barrier (input : List Byte) (boundary : Nat) : Prop :=
  2 ≤ boundary ∧ boundary + 2 ≤ input.length ∧
    (∀ start < boundary - 2, triple input start ≠ triple input (boundary - 2)) ∧
    (∀ start < boundary - 1, triple input start ≠ triple input (boundary - 1))

def SameBefore (left right : List Byte) (cutoff : Nat) : Prop :=
  ∀ index < cutoff, byteAt left index = byteAt right index

theorem triple_same (left right : List Byte) (cutoff index : Nat)
    (same : SameBefore left right cutoff) (within : index + 2 < cutoff) :
    triple left index = triple right index :=
  Prod.ext (same index (by omega)) (Prod.ext (same (index + 1) (by omega)) (same (index + 2) within))

theorem match_cannot_cross (input : List Byte) (boundary index : Nat) (found : Match)
    (barrier : Barrier input boundary) (earlier : index < boundary)
    (valid : MatchValid input index found) : index + found.length ≤ boundary := by
  obtain ⟨room, _, firstFresh, secondFresh⟩ := barrier
  obtain ⟨long, _, _, positive, _, available, matched⟩ := valid
  by_cases bounded : index + found.length ≤ boundary
  · exact bounded
  · exfalso
    by_cases before : index ≤ boundary - 2
    · let offset := boundary - 2 - index
      let start := index - found.distance + offset
      have prior : start < boundary - 2 := by dsimp [start, offset]; omega
      have submatch : PrefixMatch input start (boundary - 2) 3 := by
        intro shift small
        have inMatch : offset + shift < found.length := by dsimp [offset]; omega
        have equal := matched (offset + shift) inMatch
        have sourceEq : start + shift = index - found.distance + (offset + shift) := by
          dsimp [start]; omega
        have targetEq : boundary - 2 + shift = index + (offset + shift) := by dsimp [offset]; omega
        rw [sourceEq, targetEq]
        exact equal
      exact firstFresh start prior (matched_triple input start (boundary - 2) 3 (by omega) submatch)
    · have atLast : index = boundary - 1 := by omega
      have prior : index - found.distance < boundary - 1 := by omega
      have equal := matched_triple input (index - found.distance) index found.length long matched
      rw [atLast] at equal
      exact secondFresh (boundary - 1 - found.distance) (by simpa [atLast] using prior) equal

theorem consumed_cannot_cross (input : List Byte) (boundary index : Nat) (cache : Cache)
    (barrier : Barrier input boundary) (earlier : index < boundary)
    (exactCache : CacheExact input index cache) :
    index + consumed (bestMatch input index cache) ≤ boundary := by
  rcases best_valid_or_zero input index cache exactCache with empty | valid
  · simp only [empty, consumed, noMatch, show ¬3 ≤ 0 from by decide, ite_false]
    omega
  · have bound := match_cannot_cross input boundary index _ barrier earlier valid
    have long := valid.1
    simpa only [consumed, long, ite_true] using bound

theorem prefix_match_transport (left right : List Byte) (cutoff start index length : Nat)
    (same : SameBefore left right cutoff) (sourceBound : start + length ≤ cutoff)
    (targetBound : index + length ≤ cutoff) (matched : PrefixMatch left start index length) :
    PrefixMatch right start index length := by
  intro offset small
  rw [← same (start + offset) (by omega), ← same (index + offset) (by omega)]
  exact matched offset small

theorem match_length_same (left right : List Byte) (boundary start index : Nat)
    (leftBarrier : Barrier left boundary) (rightBarrier : Barrier right boundary)
    (sameLength : left.length = right.length) (same : SameBefore left right (boundary + 2))
    (earlier : index < boundary) (prior : start < index) (near : index - start ≤ 255)
    (key : triple left start = triple left index) :
    matchLength left start index = matchLength right start index := by
  have leftRoom : index + 3 ≤ left.length := by have := leftBarrier.2.1; omega
  have rightRoom : index + 3 ≤ right.length := by omega
  have startSame := triple_same left right (boundary + 2) start same (by omega)
  have indexSame := triple_same left right (boundary + 2) index same (by omega)
  have rightKey : triple right start = triple right index := startSame.symm.trans (key.trans indexSame)
  have leftValid := match_at_valid left start index leftRoom prior near key
  have rightValid := match_at_valid right start index rightRoom prior near rightKey
  have leftBound := match_cannot_cross left boundary index _ leftBarrier earlier leftValid
  have rightBound := match_cannot_cross right boundary index _ rightBarrier earlier rightValid
  change index + matchLength left start index ≤ boundary at leftBound
  change index + matchLength right start index ≤ boundary at rightBound
  have leftMatch := match_length_prefix left start index key
  have rightMatch := match_length_prefix right start index rightKey
  have reverseSame : SameBefore right left (boundary + 2) := fun index within => (same index within).symm
  have forward := prefix_match_transport left right (boundary + 2) start index _ same
    (by omega) (by omega) leftMatch
  have backward := prefix_match_transport right left (boundary + 2) start index _ reverseSame
    (by omega) (by omega) rightMatch
  have limitSame : matchLimit left index = matchLimit right index := by simp only [matchLimit, sameLength]
  have leftInRight : matchLength left start index ≤ matchLimit right index := by
    have limits := match_length_bounds left start index leftRoom
    unfold matchLimit
    omega
  have rightInLeft : matchLength right start index ≤ matchLimit left index := by
    have limits := match_length_bounds right start index rightRoom
    unfold matchLimit
    omega
  exact Nat.le_antisymm
    (match_length_maximal right start index _ rightRoom leftInRight forward)
    (match_length_maximal left start index _ leftRoom rightInLeft backward)

theorem lookup_same (left right : List Byte) (boundary index : Nat) (leftCache rightCache : Cache)
    (sameLength : left.length = right.length) (same : SameBefore left right (boundary + 2))
    (earlier : index < boundary) (leftExact : CacheExact left index leftCache)
    (rightExact : CacheExact right index rightCache) :
    leftCache (triple left index) = rightCache (triple right index) := by
  rw [leftExact, rightExact]
  unfold positionsBefore
  apply List.filter_congr
  intro start present
  have prior : start < index := List.mem_range.mp present
  have startSame := triple_same left right (boundary + 2) start same (by omega)
  have indexSame := triple_same left right (boundary + 2) index same (by omega)
  simp only [sameLength, startSame, indexSame]

theorem candidates_same (left right : List Byte) (index : Nat) (starts : List Nat)
    (pointwise : ∀ start ∈ starts, index - start ≤ 255 → matchAt left start index = matchAt right start index) :
    candidates left index starts = candidates right index starts := by
  induction starts with
  | nil => rfl
  | cons first rest ih =>
      have tail := ih (fun start member near => pointwise start (by simp [member]) near)
      by_cases near : index - first ≤ 255
      · have head := pointwise first (by simp) near
        simp only [candidates, near, ite_true, head, tail]
      · simp only [candidates, near, ite_false, tail]

theorem best_before_barrier_same (left right : List Byte) (boundary index : Nat) (leftCache rightCache : Cache)
    (leftBarrier : Barrier left boundary) (rightBarrier : Barrier right boundary)
    (sameLength : left.length = right.length) (same : SameBefore left right (boundary + 2))
    (earlier : index < boundary) (leftExact : CacheExact left index leftCache)
    (rightExact : CacheExact right index rightCache) :
    bestMatch left index leftCache = bestMatch right index rightCache := by
  have leftRoom : index + 3 ≤ left.length := by have := leftBarrier.2.1; omega
  have rightRoom : index + 3 ≤ right.length := by omega
  have lookup := lookup_same left right boundary index leftCache rightCache sameLength same earlier leftExact rightExact
  have pointwise : ∀ start ∈ leftCache (triple left index), index - start ≤ 255 →
      matchAt left start index = matchAt right start index := by
    intro start member near
    have known := (cache_complete left index start leftCache leftExact).mp member
    have lengths := match_length_same left right boundary start index leftBarrier rightBarrier sameLength
      same earlier known.1 near known.2.2
    simp only [matchAt, lengths]
  simp only [bestMatch, leftRoom, rightRoom, ite_true, scan_eq_choose]
  rw [← lookup, candidates_same left right index _ pointwise]

end Cryptopals.CompressionPrefixBarrier
