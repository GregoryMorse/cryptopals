import UniformBelowSchedule

set_option autoImplicit false
set_option Elab.async false

/-! A consumer may stop after any reported sample. Its final report is
determined by the words it actually consumed. -/
namespace Cryptopals.UniformBelowEarlyStop

open FiniteStoppedWindow
open UniformBelowSource
open UniformBelowSchedule (Request Run run budget)

def tracePrefix (stop : Sample → Bool) : List Sample → Run
  | [] => ⟨[], 0⟩
  | first :: rest =>
      if stop first then ⟨[first], first.used⟩ else
        let later := tracePrefix stop rest
        ⟨first :: later.outputs, first.used + later.used⟩

def runUntil (stop : Sample → Bool) (requests : List Request) (words : List Nat) : Run :=
  tracePrefix stop (run requests words).outputs

theorem run_until_cons (stop : Sample → Bool) (request : Request) (rest : List Request)
    (words : List Nat) :
    runUntil stop (request :: rest) words =
      let first := capped request.bound request.attempts words
      if stop first then ⟨[first], first.used⟩ else
        let later := runUntil stop rest (words.drop first.used)
        ⟨first :: later.outputs, first.used + later.used⟩ := rfl

theorem run_used_le_budget (stop : Sample → Bool) (requests : List Request) (words : List Nat) :
    (runUntil stop requests words).used ≤ budget requests := by
  induction requests generalizing words with
  | nil => exact Nat.zero_le _
  | cons request rest ih =>
      rw [run_until_cons, budget]
      let first := capped request.bound request.attempts words
      change (if stop first then _ else _ : Run).used ≤ _
      split
      · exact (capped_words_le request.bound request.attempts words).trans (Nat.le_add_right _ _)
      · exact Nat.add_le_add (capped_words_le request.bound request.attempts words) (ih _)

theorem run_prefix_determines (stop : Sample → Bool) (requests : List Request)
    (original changed : List Nat) (sameLength : changed.length = original.length)
    (samePrefix : changed.take (runUntil stop requests original).used =
      original.take (runUntil stop requests original).used) :
    runUntil stop requests changed = runUntil stop requests original := by
  induction requests generalizing original changed with
  | nil => rfl
  | cons request rest ih =>
      let first := capped request.bound request.attempts original
      let later := runUntil stop rest (original.drop first.used)
      have step : runUntil stop (request :: rest) original =
          if stop first then ⟨[first], first.used⟩ else
            ⟨first :: later.outputs, first.used + later.used⟩ := rfl
      have firstFits : first.used ≤ (runUntil stop (request :: rest) original).used := by
        rw [step]
        split
        · exact le_rfl
        · exact Nat.le_add_right _ _
      have firstPrefix : changed.take first.used = original.take first.used := by
        simpa only [List.take_take, Nat.min_eq_left firstFits] using
          congrArg (List.take first.used) samePrefix
      have firstSame : capped request.bound request.attempts changed = first :=
        UniformBelowStoppedWindow.capped_prefix_determines request.bound request.attempts
          original changed sameLength firstPrefix
      rw [run_until_cons, step, firstSame]
      by_cases halted : stop first = true
      · simp only [ite_eq_left halted]
      · simp only [ite_eq_right halted]
        have length : (changed.drop first.used).length = (original.drop first.used).length := by
          simp only [List.length_drop, sameLength]
        have sameTail : (changed.drop first.used).take later.used =
            (original.drop first.used).take later.used := by
          rw [step, ite_eq_right halted] at samePrefix
          change changed.take (first.used + later.used) = original.take (first.used + later.used) at samePrefix
          rw [List.take_drop, List.take_drop, samePrefix]
        rw [ih _ _ length sameTail]

def runWords {α : Type*} {total : Nat} (encode : α → Nat) (stop : Sample → Bool)
    (requests : List Request) (words : Words α total) : Run :=
  runUntil stop requests (List.ofFn fun i => encode (words i))

theorem run_words_prefix_determines {α : Type*} {total : Nat} (encode : α → Nat)
    (stop : Sample → Bool) (requests : List Request) (original changed : Words α total)
    (same : ∀ i : Fin total, i.val < (runWords encode stop requests original).used →
      changed i = original i) :
    runWords encode stop requests changed = runWords encode stop requests original := by
  unfold runWords
  apply run_prefix_determines stop requests
  · simp only [List.length_ofFn]
  · apply List.ext_getElem
    · simp only [List.length_take, List.length_ofFn]
    · intro i inside _
      have before : i < (runWords encode stop requests original).used :=
        Nat.lt_of_lt_of_le inside (List.length_take_le _ _)
      simp only [List.getElem_take, List.getElem_ofFn]
      exact congrArg encode (same _ before)

def afterRun {α : Type*} {total width : Nat} (encode : α → Nat) (stop : Sample → Bool)
    (requests : List Request) (available : budget requests + width ≤ total)
    (history : Run → Prop) : PrefixRule α total width where
  start words := (runWords encode stop requests words).used
  fits words := (Nat.add_le_add_right (run_used_le_budget stop requests _) width).trans available
  history words := history (runWords encode stop requests words)
  determined original changed earlier := by
    rw [run_words_prefix_determines encode stop requests original changed earlier]
    exact ⟨rfl, Iff.rfl⟩

theorem after_run_count {α : Type*} {total width : Nat} (encode : α → Nat) (stop : Sample → Bool)
    (requests : List Request) (available : budget requests + width ≤ total)
    (history : Run → Prop) (event : Words α width → Prop) :
    Nat.card {words : Words α total // history (runWords encode stop requests words) ∧
        event (observed (afterRun encode stop requests available history) words)} * Nat.card α ^ width =
      Nat.card {words : Words α total // history (runWords encode stop requests words)} *
        Nat.card {block : Words α width // event block} :=
  stopped_window_count (afterRun encode stop requests available history) event

end Cryptopals.UniformBelowEarlyStop
