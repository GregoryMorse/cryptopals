import FiniteStoppedWindow
import UniformBelowSource

set_option autoImplicit false

namespace Cryptopals.UniformBelowStoppedWindow

open FiniteStoppedWindow UniformBelowSource

theorem sample_prefix_determines (bound : Nat) (original changed : List Nat)
    (sameLength : changed.length = original.length)
    (samePrefix : changed.take (sample bound original).used = original.take (sample bound original).used) :
    sample bound changed = sample bound original := by
  induction original generalizing changed with
  | nil =>
    have empty : changed = [] := List.length_eq_zero_iff.mp sameLength
    rw [empty]
  | cons first rest ih =>
    cases changed with
    | nil => simp at sameLength
    | cons next later =>
      have tailLength : later.length = rest.length := by simpa using sameLength
      by_cases accepted : first < bound
      · rw [accepted_prefix bound first rest accepted] at samePrefix
        have sameWord : next = first := by simpa using samePrefix
        subst next
        simp only [accepted_prefix bound first later accepted, accepted_prefix bound first rest accepted]
      · have rejected : bound ≤ first := Nat.le_of_not_gt accepted
        rw [rejected_prefix bound first rest rejected] at samePrefix
        change next :: later.take (sample bound rest).used = first :: rest.take (sample bound rest).used at samePrefix
        obtain ⟨sameWord, tailPrefix⟩ := List.cons.inj samePrefix
        subst next
        rw [rejected_prefix bound first later rejected, rejected_prefix bound first rest rejected,
          ih later tailLength tailPrefix]

theorem capped_prefix_determines (bound attempts : Nat) (original changed : List Nat)
    (sameLength : changed.length = original.length)
    (samePrefix : changed.take (capped bound attempts original).used =
      original.take (capped bound attempts original).used) :
    capped bound attempts changed = capped bound attempts original := by
  have within := capped_words_le bound attempts original
  apply sample_prefix_determines
  · simp only [List.length_take, sameLength]
  · change (changed.take attempts).take (capped bound attempts original).used =
      (original.take attempts).take (capped bound attempts original).used
    simpa only [List.take_take, Nat.min_eq_left within] using samePrefix

def sampleWords {α : Type*} {total : Nat} (encode : α → Nat) (bound attempts : Nat)
    (words : Words α total) : Sample :=
  capped bound attempts (List.ofFn fun i => encode (words i))

theorem sample_words_prefix_determines {α : Type*} {total : Nat} (encode : α → Nat)
    (bound attempts : Nat) (original changed : Words α total)
    (same : ∀ i : Fin total, i.val < (sampleWords encode bound attempts original).used → changed i = original i) :
    sampleWords encode bound attempts changed = sampleWords encode bound attempts original := by
  unfold sampleWords
  apply capped_prefix_determines bound attempts
  · simp only [List.length_ofFn]
  · apply List.ext_getElem
    · simp only [List.length_take, List.length_ofFn]
    · intro i inside _
      have before : i < (sampleWords encode bound attempts original).used :=
        Nat.lt_of_lt_of_le inside (List.length_take_le _ _)
      simp only [List.getElem_take, List.getElem_ofFn]
      exact congrArg encode (same _ before)

def afterRequest {α : Type*} {total width : Nat} (encode : α → Nat) (bound attempts : Nat)
    (available : attempts + width ≤ total) (history : Sample → Prop) : PrefixRule α total width where
  start words := (sampleWords encode bound attempts words).used
  fits words := Nat.le_trans (Nat.add_le_add_right (capped_words_le bound attempts _) width) available
  history words := history (sampleWords encode bound attempts words)
  determined original changed earlier := by
    rw [sample_words_prefix_determines encode bound attempts original changed earlier]
    exact ⟨rfl, Iff.rfl⟩

theorem after_request_count {α : Type*} {total width : Nat} (encode : α → Nat) (bound attempts : Nat)
    (available : attempts + width ≤ total) (history : Sample → Prop) (event : Words α width → Prop) :
    Nat.card {words : Words α total // history (sampleWords encode bound attempts words) ∧
        event (observed (afterRequest encode bound attempts available history) words)} * Nat.card α ^ width =
      Nat.card {words : Words α total // history (sampleWords encode bound attempts words)} *
        Nat.card {block : Words α width // event block} :=
  stopped_window_count (afterRequest encode bound attempts available history) event

end Cryptopals.UniformBelowStoppedWindow
