import GCM64OptimizedController

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000
set_option exponentiation.threshold 4096

/-! The actual optimized recursion with its retained last accepted edit.
The observation calls and counts are unchanged by this additional state. -/
namespace Cryptopals.GCM64RetainedEdit

open GF128Rabin GCM64CandidateBasis GCM64ControllerRows GCM64TerminalReadout
open GCM64OptimizedSelection GCM64OptimizedController

structure Result where
  report : Report
  lastEdit : Nat

def run (observe : Nat → Bool) : Nat → List Nat → Nat → Result
  | 0, rows, previous => ⟨terminal rows observe, previous⟩
  | fuel + 1, rows, previous =>
    if active : 2 ≤ count rows then
      let window := select rows active (preference rows active)
      let searched := scan window observe
      match searched.answer with
      | none => ⟨⟨none, searched.queries, 1⟩, previous⟩
      | some index =>
        let edit := emitted window index
        let next := canonical (appendSuffix rows window.proposal.level edit)
        let tail := run observe fuel next edit
        ⟨⟨tail.report.answer, searched.queries + tail.report.queries, tail.report.rounds + 1⟩,
          tail.lastEdit⟩
    else ⟨terminal rows observe, previous⟩

theorem run_report (observe : Nat → Bool) (fuel : Nat) (rows : List Nat) (previous : Nat) :
    (run observe fuel rows previous).report = GCM64OptimizedController.run observe fuel rows := by
  induction fuel generalizing rows previous with
  | zero => rfl
  | succ fuel ih =>
    by_cases active : 2 ≤ count rows
    · rw [run, GCM64OptimizedController.run, dite_eq_left active, dite_eq_left active]
      set window := select rows active (preference rows active)
      cases answer : (scan window observe).answer with
      | none => simp only [answer]
      | some index =>
        simp only [answer]
        rw [ih]
    · simp only [run, GCM64OptimizedController.run, active, dite_false]

def Valid (observe : Nat → Bool) (edit : Nat) : Prop :=
  edit ≠ 0 ∧ edit < 2 ^ 2176 ∧ observe edit = true

theorem scan_edit_valid {rows : List Nat} (window : Window rows)
    (observe : Nat → Bool) (index : Nat) (answer : (scan window observe).answer = some index) :
    Valid observe (emitted window index) := by
  have sound := FiniteFirstAccepted.answer_sound
    (fun position => observe (emitted window position) && improves window position)
    1 (2 ^ window.proposal.entries.length - 1) index answer
  have positive : 0 < index := by omega
  have inside : index < 2 ^ window.proposal.entries.length := by omega
  have both : observe (emitted window index) = true ∧ improves window index = true := by
    simpa only [Bool.and_eq_true] using sound.2.2
  exact ⟨emitted_nonzero window index positive inside, emitted_bound window index, both.1⟩

theorem run_preserves_edit (observe : Nat → Bool) (fuel : Nat) (rows : List Nat)
    (previous : Nat) (valid : Valid observe previous) :
    Valid observe (run observe fuel rows previous).lastEdit := by
  induction fuel generalizing rows previous with
  | zero => exact valid
  | succ fuel ih =>
    rw [run]
    split
    · rename_i active
      set window := select rows active (preference rows active)
      cases answer : (scan window observe).answer with
      | none => simpa only [answer] using valid
      | some index =>
        simpa only [answer] using ih _ _ (scan_edit_valid window observe index answer)
    · exact valid

theorem active_run_has_edit (actual : GF128Bit.Word) (observe : Nat → Bool)
    (correct : Correct actual observe) (fuel : Nat) (rows : List Nat) (previous : Nat)
    (active : 2 ≤ count rows)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows)) :
    Valid observe (run observe (fuel + 1) rows previous).lastEdit := by
  rw [run, dite_eq_left active]
  set window := select rows active (preference rows active)
  obtain ⟨index, answer, _, _, _, _⟩ := scan_correct window actual observe correct retained
  simp only [answer]
  exact run_preserves_edit observe fuel _ _ (scan_edit_valid window observe index answer)

theorem empty_count : count [] = 128 := by decide +kernel

def recover (observe : Nat → Bool) : Result := run observe 127 (canonical []) 0

theorem recover_report (observe : Nat → Bool) :
    (recover observe).report = GCM64OptimizedController.recover observe :=
  run_report observe 127 (canonical []) 0

theorem recover_correct (actual : GF128Bit.Word) (observe : Nat → Bool)
    (correct : Correct actual observe) : (recover observe).report.answer = some actual := by
  rw [recover_report]
  exact GCM64OptimizedController.recover_correct actual observe correct

theorem recover_query_cap (observe : Nat → Bool) :
    (recover observe).report.queries ≤ 16646018 := by
  rw [recover_report]
  exact GCM64OptimizedController.recover_query_cap observe

theorem recover_round_cap (observe : Nat → Bool) :
    (recover observe).report.rounds ≤ 127 := by
  rw [recover_report]
  exact GCM64OptimizedController.recover_round_cap observe

theorem recover_valid_edit (actual : GF128Bit.Word) (observe : Nat → Bool)
    (correct : Correct actual observe) : Valid observe (recover observe).lastEdit := by
  apply active_run_has_edit actual observe correct 126 (canonical []) 0
  · rw [canonical_count, empty_count]
    decide
  · rw [canonical_kernel]
    change equations [] (wordToField actual) = 0
    rw [equations_zero_iff]
    simp

theorem recover_edit_zero_effect (actual : GF128Bit.Word) (observe : Nat → Bool)
    (correct : Correct actual observe) :
    GCM64RankRefinement.keyEffect (recover observe).lastEdit (wordToField actual) = 0 := by
  obtain ⟨nonzero, _, accepted⟩ := recover_valid_edit actual observe correct
  exact (correct _ nonzero).mp accepted

theorem whole_bad_event_empty (observations : GF128Bit.Word → Nat → Bool)
    (correct : ∀ actual, Correct actual (observations actual)) :
    {actual | (recover (observations actual)).report.answer ≠ some actual ∨
      ¬Valid (observations actual) (recover (observations actual)).lastEdit} = ∅ := by
  ext actual
  simp only [Set.mem_ofPred_eq, Set.mem_empty_iff_false, iff_false, not_or, not_not]
  exact ⟨recover_correct actual _ (correct actual), recover_valid_edit actual _ (correct actual)⟩

end Cryptopals.GCM64RetainedEdit
