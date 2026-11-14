import CompressionSuffixGap

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionSuffixReplacement

open LZSS CompressionPrefixBarrier CompressionSuffixGap

def Admitted (input : List Byte) (boundary source : Nat) : Prop :=
  Barrier input boundary ∧ boundary + 4 ≤ input.length ∧ input.length - boundary ≤ 255 ∧
    source < boundary ∧ boundary - source ≤ 255 ∧
    positionsBefore input boundary (triple input boundary) = [source] ∧
    PrefixMatch input source boundary (input.length - boundary)

/-- A finite structural certificate, with no compression outputs or score
inequalities supplied by the caller. -/
def checkAdmitted (input : List Byte) (boundary source : Nat) : Bool :=
  decide (2 ≤ boundary ∧ boundary + 4 ≤ input.length ∧ input.length - boundary ≤ 255 ∧
      source < boundary ∧ boundary - source ≤ 255) &&
    ((List.range (boundary - 2)).all (fun start => decide
      (triple input start ≠ triple input (boundary - 2))) &&
    ((List.range (boundary - 1)).all (fun start => decide
      (triple input start ≠ triple input (boundary - 1))) &&
    (decide (positionsBefore input boundary (triple input boundary) = [source]) &&
    (List.range (input.length - boundary)).all (fun offset => decide
      (byteAt input (source + offset) = byteAt input (boundary + offset))))))

theorem checked_admitted (input : List Byte) (boundary source : Nat)
    (accepted : checkAdmitted input boundary source = true) : Admitted input boundary source := by
  simp only [checkAdmitted, Bool.and_eq_true] at accepted
  obtain ⟨bounds, first, second, single, copied⟩ := accepted
  have shape : 2 ≤ boundary ∧ boundary + 4 ≤ input.length ∧ input.length - boundary ≤ 255 ∧
      source < boundary ∧ boundary - source ≤ 255 := of_decide_eq_true bounds
  refine ⟨⟨shape.1, by omega, ?_, ?_⟩, shape.2.1, shape.2.2.1, shape.2.2.2.1,
    shape.2.2.2.2, of_decide_eq_true single, ?_⟩
  · intro start prior
    exact of_decide_eq_true (List.all_eq_true.mp first start (List.mem_range.mpr prior))
  · intro start prior
    exact of_decide_eq_true (List.all_eq_true.mp second start (List.mem_range.mpr prior))
  · intro offset within
    exact of_decide_eq_true (List.all_eq_true.mp copied offset (List.mem_range.mpr within))

theorem fresh_triple_transport (left right : List Byte) (cutoff cut : Nat)
    (same : SameBefore left right cutoff) (within : cut + 2 < cutoff)
    (fresh : ∀ start < cut, triple left start ≠ triple left cut) :
    ∀ start < cut, triple right start ≠ triple right cut := by
  intro start prior equal
  have startSame := triple_same left right cutoff start same (by omega)
  have cutSame := triple_same left right cutoff cut same within
  exact fresh start prior (startSame.trans (equal.trans cutSame.symm))

theorem barrier_transport (left right : List Byte) (boundary : Nat)
    (sameLength : left.length = right.length) (same : SameBefore left right (boundary + 2))
    (barrier : Barrier left boundary) : Barrier right boundary := by
  obtain ⟨room, lengthBound, first, second⟩ := barrier
  refine ⟨room, by omega, ?_, ?_⟩
  · exact fresh_triple_transport left right (boundary + 2) (boundary - 2) same (by omega) first
  · exact fresh_triple_transport left right (boundary + 2) (boundary - 1) same (by omega) second

theorem byte_at_append_prefix (prefixBytes suffix : List Byte) (index : Nat)
    (within : index < prefixBytes.length) :
    byteAt (prefixBytes ++ suffix) index = byteAt prefixBytes index := by
  simp only [byteAt, List.getElem?_append_left within]

theorem byte_at_append_last (prefixBytes : List Byte) (value : Byte) :
    byteAt (prefixBytes ++ [value]) prefixBytes.length = value := by
  simp [byteAt]

theorem replacement_same_before (prefixBytes : List Byte) (left right : Byte) :
    SameBefore (prefixBytes ++ [left]) (prefixBytes ++ [right]) prefixBytes.length := by
  intro index within
  rw [byte_at_append_prefix prefixBytes [left] index within,
    byte_at_append_prefix prefixBytes [right] index within]

theorem replacement_two_byte_gap (prefixBytes : List Byte) (good bad : Byte) (boundary source : Nat)
    (different : good ≠ bad) (admitted : Admitted (prefixBytes ++ [good]) boundary source) :
    (compress (prefixBytes ++ [good])).length + 2 = (compress (prefixBytes ++ [bad])).length := by
  let left := prefixBytes ++ [good]
  let right := prefixBytes ++ [bad]
  change Admitted left boundary source at admitted
  obtain ⟨leftBarrier, room, small, sourceBefore, near, single, full⟩ := admitted
  have leftLength : left.length = prefixBytes.length + 1 := by simp [left]
  have rightLength : right.length = prefixBytes.length + 1 := by simp [right]
  have sameLength : left.length = right.length := leftLength.trans rightLength.symm
  have samePrefix : SameBefore left right prefixBytes.length := replacement_same_before prefixBytes good bad
  have sameBoundary : SameBefore left right (boundary + 2) := by
    intro index within
    apply samePrefix index
    omega
  have rightBarrier := barrier_transport left right boundary sameLength sameBoundary leftBarrier
  have sameLookup : SameBefore left right (boundary + 1 + 2) := by
    intro index within
    apply samePrefix index
    omega
  have lookup := lookup_same left right (boundary + 1) boundary (positionsBefore left boundary)
    (positionsBefore right boundary) sameLength sameLookup (by omega) (fun _ => rfl) (fun _ => rfl)
  have rightSingle : positionsBefore right boundary (triple right boundary) = [source] := lookup.symm.trans single
  have rightPartial : PrefixMatch right source boundary (right.length - boundary - 1) := by
    apply prefix_match_transport left right prefixBytes.length source boundary _ samePrefix (by omega) (by omega)
    intro offset within
    exact full offset (by omega)
  have mismatch : byteAt right (source + (right.length - boundary - 1)) ≠
      byteAt right (boundary + (right.length - boundary - 1)) := by
    have sourceWithin : source + (right.length - boundary - 1) < prefixBytes.length := by omega
    have endIndex : boundary + (right.length - boundary - 1) = prefixBytes.length := by omega
    have copied := full (right.length - boundary - 1) (by omega)
    rw [endIndex] at copied
    have lastGood : byteAt left prefixBytes.length = good := byte_at_append_last prefixBytes good
    have lastBad : byteAt right prefixBytes.length = bad := byte_at_append_last prefixBytes bad
    have sourceSame := samePrefix (source + (right.length - boundary - 1)) sourceWithin
    intro equal
    rw [endIndex, lastBad] at equal
    exact different (lastGood.symm.trans (copied.symm.trans (sourceSame.trans equal)))
  exact two_byte_gap left right boundary source leftBarrier rightBarrier sameLength sameBoundary
    room small single rightSingle near full rightPartial mismatch

theorem checked_replacement_two_byte_gap (prefixBytes : List Byte) (good bad : Byte) (boundary source : Nat)
    (different : good ≠ bad) (accepted : checkAdmitted (prefixBytes ++ [good]) boundary source = true) :
    (compress (prefixBytes ++ [good])).length + 2 = (compress (prefixBytes ++ [bad])).length :=
  replacement_two_byte_gap prefixBytes good bad boundary source different
    (checked_admitted (prefixBytes ++ [good]) boundary source accepted)

end Cryptopals.CompressionSuffixReplacement
