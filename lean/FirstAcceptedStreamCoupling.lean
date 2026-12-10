import Rsa39FirstPrimeLaw
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! A bounded first-accepted sequential sampler consumes exactly the rejected
prefix and the first accepted word of a reserved table. Its unread suffix is
irrelevant and need not be supplied by an on-demand source. -/
namespace Cryptopals.FirstAcceptedStreamCoupling

open Cryptopals.Rsa39FirstPrimeLaw

def consume {Raw : Type*} (good : Raw → Bool) :
    Nat → List Raw → Option Raw × List Raw × Nat
  | 0, stream => (none, stream, 0)
  | _ + 1, [] => (none, [], 0)
  | remaining + 1, word :: rest =>
      if good word then (some word, rest, 1)
      else
        let tail := consume good remaining rest
        (tail.1, tail.2.1, tail.2.2 + 1)

theorem consume_rejected_prefix {Raw : Type*}
    (good : Raw → Bool) (rejected : List Raw)
    (accepted : Raw) (suffix : List Raw) (cap : Nat)
    (allRejected : ∀ word ∈ rejected, good word = false)
    (acceptedGood : good accepted = true)
    (within : rejected.length + 1 ≤ cap) :
    consume good cap (rejected ++ accepted :: suffix) =
      (some accepted, suffix, rejected.length + 1) := by
  induction rejected generalizing cap with
  | nil =>
      cases cap with
      | zero => omega
      | succ remaining => simp [consume, acceptedGood]
  | cons word rest ih =>
      cases cap with
      | zero => simp at within
      | succ remaining =>
          have wordRejected : good word = false :=
            allRejected word (by simp)
          have restRejected : ∀ item ∈ rest, good item = false := by
            intro item member
            exact allRejected item (by simp [member])
          have restWithin : rest.length + 1 ≤ remaining := by
            simp only [List.length_cons] at within
            omega
          have tail := ih remaining restRejected restWithin
          simp [consume, wordRejected, tail, List.length_cons]

theorem first_good_decompose {Raw : Type*}
    (good : Raw → Bool) (table : List Raw) (accepted : Raw)
    (found : firstGood good table = some accepted) :
    ∃ rejected unread,
      table = rejected ++ accepted :: unread ∧
      ∀ word ∈ rejected, good word = false := by
  induction table with
  | nil => simp [firstGood] at found
  | cons word rest ih =>
      cases hgood : good word with
      | true =>
          have equal : word = accepted := by
            simpa [firstGood, hgood] using found
          subst word
          exact ⟨[], rest, rfl, by simp⟩
      | false =>
          have foundRest : firstGood good rest = some accepted := by
            simpa [firstGood, hgood] using found
          obtain ⟨rejected, unread, tableEq, allRejected⟩ := ih foundRest
          refine ⟨word :: rejected, unread, ?_, ?_⟩
          · simp [tableEq]
          · intro item member
            simp only [List.mem_cons] at member
            rcases member with head | tail
            · simpa [head] using hgood
            · exact allRejected item tail

theorem first_good_table_consumed {Raw : Type*}
    (good : Raw → Bool) (table : List Raw) (accepted : Raw)
    (suffix : List Raw) (cap : Nat)
    (tableLength : table.length = cap)
    (found : firstGood good table = some accepted) :
    ∃ used unread,
      table = used ++ unread ∧
      used.length ≤ cap ∧
      consume good cap (used ++ suffix) =
        (some accepted, suffix, used.length) := by
  obtain ⟨rejected, unread, tableEq, allRejected⟩ :=
    first_good_decompose good table accepted found
  refine ⟨rejected ++ [accepted], unread, ?_, ?_, ?_⟩
  · simpa [List.append_assoc] using tableEq
  · have lengths := congrArg List.length tableEq
    simp only [List.length_append, List.length_cons] at lengths
    simp only [List.length_append, List.length_singleton]
    omega
  · simp only [List.length_append, List.length_singleton]
    have within : rejected.length + 1 ≤ cap := by
      have lengths := congrArg List.length tableEq
      simp only [List.length_append, List.length_cons] at lengths
      omega
    simpa [List.append_assoc] using
      (consume_rejected_prefix good rejected accepted suffix cap
        allRejected (firstGood_output_good good table accepted found)
        within)

theorem first_good_none_all_rejected {Raw : Type*}
    (good : Raw → Bool) (table : List Raw)
    (noneFound : firstGood good table = none) :
    ∀ word ∈ table, good word = false := by
  induction table with
  | nil => simp
  | cons head rest ih =>
      have headRejected : good head = false := by
        cases hgood : good head with
        | false => rfl
        | true => simp [firstGood, hgood] at noneFound
      have restNone : firstGood good rest = none := by
        simpa [firstGood, headRejected] using noneFound
      intro word member
      simp only [List.mem_cons] at member
      rcases member with headEq | restMember
      · simpa [headEq] using headRejected
      · exact ih restNone word restMember

theorem consume_rejected_table {Raw : Type*}
    (good : Raw → Bool) (table suffix : List Raw) (cap : Nat)
    (tableLength : table.length = cap)
    (allRejected : ∀ word ∈ table, good word = false) :
    consume good cap (table ++ suffix) = (none, suffix, cap) := by
  induction table generalizing cap with
  | nil =>
      have capZero : cap = 0 := by simpa using tableLength.symm
      subst cap
      simp [consume]
  | cons head rest ih =>
      cases cap with
      | zero => simp at tableLength
      | succ remaining =>
          have headRejected : good head = false :=
            allRejected head (by simp)
          have restRejected : ∀ word ∈ rest, good word = false := by
            intro word member
            exact allRejected word (by simp [member])
          have restLength : rest.length = remaining := by
            simp only [List.length_cons] at tableLength
            omega
          have restRun := ih remaining restLength restRejected
          simp [consume, headRejected, restRun]

theorem first_good_none_consumed {Raw : Type*}
    (good : Raw → Bool) (table suffix : List Raw) (cap : Nat)
    (tableLength : table.length = cap)
    (noneFound : firstGood good table = none) :
    consume good cap (table ++ suffix) = (none, suffix, cap) :=
  consume_rejected_table good table suffix cap tableLength
    (first_good_none_all_rejected good table noneFound)

/-- Run a fixed number of successful capped requests on one sequential stream.
The result includes the stream left for later requests and the exact raw-word
count. A missing accepted word stops the run. -/
def consumeMany {Raw : Type*} (good : Raw → Bool) (cap : Nat) :
    Nat → List Raw → Option (List Raw × List Raw × Nat)
  | 0, stream => some ([], stream, 0)
  | requests + 1, stream =>
      let first := consume good cap stream
      match first.1 with
      | none => none
      | some word =>
          match consumeMany good cap requests first.2.1 with
          | none => none
          | some (words, tail, cost) =>
              some (word :: words, tail, first.2.2 + cost)

/-- Every list of successful reserved tables can be coupled to one sequential
stream containing only the words actually read at each request. The suffix of
each reserved table is never placed on that stream. -/
theorem successful_tables_stream {Raw : Type*}
    (good : Raw → Bool) (cap : Nat)
    {tables : List (List Raw)} {outputs : List Raw}
    (admitted : List.Forall₂
      (fun table output =>
        table.length = cap ∧ firstGood good table = some output)
      tables outputs)
    (suffix : List Raw) :
    ∃ usedSegments : List (List Raw),
      usedSegments.length = tables.length ∧
      List.Forall₂
        (fun table used =>
          ∃ unread, table = used ++ unread ∧ used.length ≤ cap)
        tables usedSegments ∧
      consumeMany good cap tables.length
        (usedSegments.flatten ++ suffix) =
          some (outputs, suffix, (usedSegments.map List.length).sum) := by
  induction admitted with
  | nil =>
      exact ⟨[], rfl, .nil, by simp [consumeMany]⟩
  | @cons table output tables outputs pair rest ih =>
      obtain ⟨tableLength, found⟩ := pair
      obtain ⟨usedRest, restLength, restSplit, restRun⟩ := ih
      obtain ⟨used, unread, tableSplit, usedBound, firstRun⟩ :=
        first_good_table_consumed good table output
          (usedRest.flatten ++ suffix) cap tableLength found
      refine ⟨used :: usedRest, by simp [restLength], ?_, ?_⟩
      · exact .cons ⟨unread, tableSplit, usedBound⟩ restSplit
      · simp only [List.length_cons, List.flatten_cons,
          List.map_cons, List.sum_cons]
        simp [consumeMany, List.append_assoc, firstRun, restRun]

/-- After any finite sequence of successful requests, an exhausted reached
table consumes all of its reserved words and stops the sequential run. -/
theorem successful_tables_then_exhaustion {Raw : Type*}
    (good : Raw → Bool) (cap : Nat)
    {tables : List (List Raw)} {outputs : List Raw}
    (admitted : List.Forall₂
      (fun table output =>
        table.length = cap ∧ firstGood good table = some output)
      tables outputs)
    (exhausted suffix : List Raw)
    (exhaustedLength : exhausted.length = cap)
    (exhaustedNone : firstGood good exhausted = none) :
    ∃ usedSegments : List (List Raw),
      usedSegments.length = tables.length ∧
      List.Forall₂
        (fun table used =>
          ∃ unread, table = used ++ unread ∧ used.length ≤ cap)
        tables usedSegments ∧
      consumeMany good cap (tables.length + 1)
        (usedSegments.flatten ++ exhausted ++ suffix) = none ∧
      consume good cap (exhausted ++ suffix) = (none, suffix, cap) := by
  induction admitted with
  | nil =>
      refine ⟨[], rfl, .nil, ?_,
        first_good_none_consumed good exhausted suffix cap
          exhaustedLength exhaustedNone⟩
      simp [consumeMany, first_good_none_consumed good exhausted suffix cap
        exhaustedLength exhaustedNone]
  | @cons table output tables outputs pair rest ih =>
      obtain ⟨tableLength, found⟩ := pair
      obtain ⟨usedRest, restLength, restSplit, abortRun, exhaustedRun⟩ := ih
      obtain ⟨used, unread, tableSplit, usedBound, firstRun⟩ :=
        first_good_table_consumed good table output
          (usedRest.flatten ++ exhausted ++ suffix) cap tableLength found
      refine ⟨used :: usedRest, by simp [restLength],
        .cons ⟨unread, tableSplit, usedBound⟩ restSplit, ?_, exhaustedRun⟩
      simp only [List.length_cons, List.flatten_cons, List.append_assoc]
      have firstRun' :
          consume good cap
            (used ++ (usedRest.flatten ++ (exhausted ++ suffix))) =
            (some output, usedRest.flatten ++ (exhausted ++ suffix),
              used.length) := by
        simpa only [List.append_assoc] using firstRun
      have abortRun' :
          consumeMany good cap (tables.length + 1)
            (usedRest.flatten ++ (exhausted ++ suffix)) = none := by
        simpa only [List.append_assoc] using abortRun
      rw [consumeMany]
      simp only [firstRun', abortRun']

end Cryptopals.FirstAcceptedStreamCoupling
