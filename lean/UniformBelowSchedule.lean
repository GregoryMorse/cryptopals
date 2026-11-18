import UniformBelowStoppedWindow

set_option autoImplicit false

/-! A finite schedule of capped requests sharing one source. Each request
starts immediately after the words already consumed. -/
namespace Cryptopals.UniformBelowSchedule

open FiniteStoppedWindow UniformBelowSource UniformBelowStoppedWindow

structure Request where
  bound : Nat
  attempts : Nat

structure Run where
  outputs : List Sample
  used : Nat

def budget : List Request → Nat
  | [] => 0
  | request :: rest => request.attempts + budget rest

def run : List Request → List Nat → Run
  | [], _ => ⟨[], 0⟩
  | request :: rest, words =>
    let first := capped request.bound request.attempts words
    let later := run rest (words.drop first.used)
    ⟨first :: later.outputs, first.used + later.used⟩

theorem run_outputs_length (requests : List Request) (words : List Nat) :
    (run requests words).outputs.length = requests.length := by
  induction requests generalizing words with
  | nil => rfl
  | cons request rest ih => simp [run, ih]

theorem run_used_le_budget (requests : List Request) (words : List Nat) :
    (run requests words).used ≤ budget requests := by
  induction requests generalizing words with
  | nil => exact Nat.le_refl _
  | cons request rest ih =>
    exact Nat.add_le_add (capped_words_le request.bound request.attempts words) (ih _)

theorem run_used_le_length (requests : List Request) (words : List Nat) :
    (run requests words).used ≤ words.length := by
  induction requests generalizing words with
  | nil => exact Nat.zero_le _
  | cons request rest ih =>
    let first := capped request.bound request.attempts words
    have firstFits : first.used ≤ words.length :=
      (used_le request.bound (words.take request.attempts)).trans (List.length_take_le' _ _)
    have laterFits := ih (words.drop first.used)
    rw [List.length_drop] at laterFits
    change first.used + (run rest (words.drop first.used)).used ≤ words.length
    omega

theorem run_append (first later : List Request) (words : List Nat) :
    run (first ++ later) words =
      let front := run first words
      let back := run later (words.drop front.used)
      ⟨front.outputs ++ back.outputs, front.used + back.used⟩ := by
  induction first generalizing words with
  | nil => simp only [run, List.nil_append, List.drop_zero, Nat.zero_add]
  | cons request rest ih =>
    simp only [List.cons_append, run, ih, List.drop_drop, Nat.add_assoc]

theorem run_prefix_determines (requests : List Request) (original changed : List Nat)
    (sameLength : changed.length = original.length)
    (samePrefix : changed.take (run requests original).used = original.take (run requests original).used) :
    run requests changed = run requests original := by
  induction requests generalizing original changed with
  | nil => rfl
  | cons request rest ih =>
    let first := capped request.bound request.attempts original
    let later := run rest (original.drop first.used)
    change changed.take (first.used + later.used) = original.take (first.used + later.used) at samePrefix
    have firstPrefix : changed.take first.used = original.take first.used := by
      simpa only [List.take_take, Nat.min_eq_left (Nat.le_add_right _ _)] using
        congrArg (List.take first.used) samePrefix
    have firstSame := capped_prefix_determines request.bound request.attempts original changed sameLength firstPrefix
    have tailLength : (changed.drop first.used).length = (original.drop first.used).length := by
      simp only [List.length_drop, sameLength]
    have tailPrefix : (changed.drop first.used).take later.used = (original.drop first.used).take later.used := by
      rw [List.take_drop, List.take_drop, samePrefix]
    have laterSame := ih _ _ tailLength tailPrefix
    simp only [run, firstSame]
    change Run.mk (first :: (run rest (changed.drop first.used)).outputs)
      (first.used + (run rest (changed.drop first.used)).used) = _
    rw [laterSame]

def runWords {α : Type*} {total : Nat} (encode : α → Nat) (requests : List Request)
    (words : Words α total) : Run :=
  run requests (List.ofFn fun i => encode (words i))

theorem run_words_prefix_determines {α : Type*} {total : Nat} (encode : α → Nat) (requests : List Request)
    (original changed : Words α total)
    (same : ∀ i : Fin total, i.val < (runWords encode requests original).used → changed i = original i) :
    runWords encode requests changed = runWords encode requests original := by
  unfold runWords
  apply run_prefix_determines requests
  · simp only [List.length_ofFn]
  · apply List.ext_getElem
    · simp only [List.length_take, List.length_ofFn]
    · intro i inside _
      have before : i < (runWords encode requests original).used :=
        Nat.lt_of_lt_of_le inside (List.length_take_le _ _)
      simp only [List.getElem_take, List.getElem_ofFn]
      exact congrArg encode (same _ before)

def afterSchedule {α : Type*} {total width : Nat} (encode : α → Nat) (requests : List Request)
    (available : budget requests + width ≤ total) (history : Run → Prop) : PrefixRule α total width where
  start words := (runWords encode requests words).used
  fits words := Nat.le_trans (Nat.add_le_add_right (run_used_le_budget requests _) width) available
  history words := history (runWords encode requests words)
  determined original changed earlier := by
    rw [run_words_prefix_determines encode requests original changed earlier]
    exact ⟨rfl, Iff.rfl⟩

theorem after_schedule_count {α : Type*} {total width : Nat} (encode : α → Nat) (requests : List Request)
    (available : budget requests + width ≤ total) (history : Run → Prop) (event : Words α width → Prop) :
    Nat.card {words : Words α total // history (runWords encode requests words) ∧
        event (observed (afterSchedule encode requests available history) words)} * Nat.card α ^ width =
      Nat.card {words : Words α total // history (runWords encode requests words)} *
        Nat.card {block : Words α width // event block} :=
  stopped_window_count (afterSchedule encode requests available history) event

def nextSample {α : Type*} {total : Nat} (encode : α → Nat) (requests : List Request)
    (request : Request) (words : Words α total) : Sample :=
  capped request.bound request.attempts
    ((List.ofFn fun i => encode (words i)).drop (runWords encode requests words).used)

theorem run_words_append_request {α : Type*} {total : Nat} (encode : α → Nat)
    (requests : List Request) (request : Request) (words : Words α total) :
    runWords encode (requests ++ [request]) words =
      let prior := runWords encode requests words
      let next := nextSample encode requests request words
      ⟨prior.outputs ++ [next], prior.used + next.used⟩ := by
  simp only [runWords, run_append, run, nextSample, Nat.add_zero]

private theorem encoded_window {α : Type*} {total width : Nat} (encode : α → Nat)
    (words : Words α total) (start : Nat) (fits : start + width ≤ total) :
    ((List.ofFn fun i => encode (words i)).drop start).take width =
      List.ofFn (fun i => encode (window words start fits i)) := by
  apply List.ext_getElem
  · simp only [List.length_ofFn, List.length_take, List.length_drop, Nat.min_eq_left (by omega : width ≤ total - start)]
  · intro i _ _
    simp only [List.getElem_take, List.getElem_drop, List.getElem_ofFn, window]

theorem next_sample_window {α : Type*} {total : Nat} (encode : α → Nat) (requests : List Request)
    (request : Request) (available : budget requests + request.attempts ≤ total)
    (history : Run → Prop) (words : Words α total) :
    nextSample encode requests request words = sampleWords encode request.bound request.attempts
      (observed (afterSchedule encode requests available history) words) := by
  let rule := afterSchedule encode requests available history
  let wordList := List.ofFn fun i => encode (observed rule words i)
  have exactLength : wordList.length = request.attempts := List.length_ofFn
  change sample request.bound (((List.ofFn fun i => encode (words i)).drop (rule.start words)).take request.attempts) =
    sample request.bound (wordList.take request.attempts)
  rw [encoded_window encode words (rule.start words) (rule.fits words),
    List.take_of_length_le exactLength.le]; rfl

theorem next_request_count {α : Type*} {total : Nat} (encode : α → Nat) (requests : List Request)
    (request : Request) (available : budget requests + request.attempts ≤ total)
    (history : Run → Prop) (event : Sample → Prop) :
    Nat.card {words : Words α total // history (runWords encode requests words) ∧
        event (nextSample encode requests request words)} * Nat.card α ^ request.attempts =
      Nat.card {words : Words α total // history (runWords encode requests words)} *
        Nat.card {block : Words α request.attempts // event (sampleWords encode request.bound request.attempts block)} := by
  simp only [next_sample_window encode requests request available history]
  exact after_schedule_count encode requests available history
    (fun block => event (sampleWords encode request.bound request.attempts block))

end Cryptopals.UniformBelowSchedule
