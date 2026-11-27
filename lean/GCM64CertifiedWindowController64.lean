import GCM64RetainedEdit

set_option autoImplicit false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000
set_option exponentiation.threshold 4096

/-! The full variable-window controller theorem is independent of how a
public window is selected. Any selector that supplies the checked `Valid`
certificate has the same exact answer, finite observation cap and retained
accepted edit. This matches the source's preferred/fallback validation
boundary without requiring the two implementations to choose identical rows. -/
namespace Cryptopals.GCM64CertifiedWindowController64

open GF128Rabin GCM64CandidateBasis GCM64ControllerRows GCM64TerminalReadout
open GCM64OptimizedSelection GCM64OptimizedController

abbrev CertifiedChooser :=
  (rows : List Nat) → (active : 2 ≤ count rows) → Window rows

def run (choose : CertifiedChooser) (observe : Nat → Bool) :
    Nat → List Nat → Nat → GCM64RetainedEdit.Result
  | 0, rows, previous => ⟨terminal rows observe, previous⟩
  | fuel + 1, rows, previous =>
      if active : 2 ≤ count rows then
        let window := choose rows active
        let searched := scan window observe
        match searched.answer with
        | none => ⟨⟨none, searched.queries, 1⟩, previous⟩
        | some index =>
            let edit := emitted window index
            let next := canonical (appendSuffix rows window.proposal.level edit)
            let tail := run choose observe fuel next edit
            ⟨⟨tail.report.answer, searched.queries + tail.report.queries,
                tail.report.rounds + 1⟩, tail.lastEdit⟩
      else ⟨terminal rows observe, previous⟩

theorem run_bounds (choose : CertifiedChooser) (observe : Nat → Bool)
    (fuel : Nat) (rows : List Nat) (previous : Nat) :
    (run choose observe fuel rows previous).report.queries ≤ fuel * 131071 + 1 ∧
      (run choose observe fuel rows previous).report.rounds ≤ fuel := by
  induction fuel generalizing rows previous with
  | zero =>
      exact ⟨terminal_query_cap rows observe,
        by simp [run, GCM64FiniteController.terminal_rounds]⟩
  | succ fuel ih =>
      rw [run]
      split
      · rename_i active
        set window := choose rows active
        have cap := scan_query_cap window observe
        cases answer : (scan window observe).answer with
        | none => simp only [answer]; constructor <;> omega
        | some index =>
            simp only [answer]
            have tail := ih
              (canonical (appendSuffix rows window.proposal.level
                (emitted window index))) (emitted window index)
            constructor <;> omega
      · have cap := terminal_query_cap rows observe
        have rounds := GCM64FiniteController.terminal_rounds rows observe
        change (terminal rows observe).queries ≤ (fuel + 1) * 131071 + 1 ∧
          (terminal rows observe).rounds ≤ fuel + 1
        constructor <;> omega

theorem run_correct (choose : CertifiedChooser) (observe : Nat → Bool)
    (actual : GF128Bit.Word) (correct : Correct actual observe)
    (fuel : Nat) (rows : List Nat) (previous : Nat)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows))
    (enough : count rows ≤ fuel + 1) :
    (run choose observe fuel rows previous).report.answer = some actual := by
  induction fuel generalizing rows previous with
  | zero => exact terminal_correct rows observe actual correct retained enough
  | succ fuel ih =>
      by_cases active : 2 ≤ count rows
      · rw [run, dite_eq_left active]
        set window := choose rows active
        obtain ⟨index, result, _, _, preserved, decrease⟩ :=
          scan_correct window actual observe correct retained
        have nextRetained : wordToField actual ∈ LinearMap.ker
            (equations (canonical (appendSuffix rows window.proposal.level
              (emitted window index)))) := by
          rwa [canonical_kernel]
        have nextBound : count (canonical (appendSuffix rows window.proposal.level
            (emitted window index))) ≤ fuel + 1 := by
          rw [canonical_count]
          omega
        have next := ih
          (canonical (appendSuffix rows window.proposal.level
            (emitted window index))) (emitted window index)
          nextRetained nextBound
        simpa only [result] using next
      · simpa only [run, active, dite_false] using
          terminal_correct rows observe actual correct retained
            (show count rows ≤ 1 by omega)

theorem run_preserves_edit (choose : CertifiedChooser) (observe : Nat → Bool)
    (fuel : Nat) (rows : List Nat) (previous : Nat)
    (valid : GCM64RetainedEdit.Valid observe previous) :
    GCM64RetainedEdit.Valid observe
      (run choose observe fuel rows previous).lastEdit := by
  induction fuel generalizing rows previous with
  | zero => exact valid
  | succ fuel ih =>
      rw [run]
      split
      · rename_i active
        set window := choose rows active
        cases answer : (scan window observe).answer with
        | none => simpa only [answer] using valid
        | some index =>
            simpa only [answer] using
              ih _ _ (GCM64RetainedEdit.scan_edit_valid window observe index answer)
      · exact valid

def recover (choose : CertifiedChooser) (observe : Nat → Bool) :
    GCM64RetainedEdit.Result := run choose observe 127 (canonical []) 0

theorem recover_correct (choose : CertifiedChooser) (actual : GF128Bit.Word)
    (observe : Nat → Bool) (correct : Correct actual observe) :
    (recover choose observe).report.answer = some actual := by
  apply run_correct choose observe actual correct 127 (canonical []) 0
  · rw [canonical_kernel]
    change equations [] (wordToField actual) = 0
    rw [equations_zero_iff]
    simp
  · exact count_le _

theorem recover_resources (choose : CertifiedChooser) (observe : Nat → Bool) :
    (recover choose observe).report.queries ≤ 16646018 ∧
      (recover choose observe).report.rounds ≤ 127 :=
  run_bounds choose observe 127 (canonical []) 0

theorem recover_valid_edit (choose : CertifiedChooser) (actual : GF128Bit.Word)
    (observe : Nat → Bool) (correct : Correct actual observe) :
    GCM64RetainedEdit.Valid observe (recover choose observe).lastEdit := by
  change GCM64RetainedEdit.Valid observe
    (run choose observe 127 (canonical []) 0).lastEdit
  rw [run, dite_eq_left (show 2 ≤ count (canonical []) by
    rw [canonical_count, GCM64RetainedEdit.empty_count]; decide)]
  set window := choose (canonical []) (by
    rw [canonical_count, GCM64RetainedEdit.empty_count]; decide)
  obtain ⟨index, answer, _, _, _, _⟩ :=
    scan_correct window actual observe correct (by
      rw [canonical_kernel]
      change equations [] (wordToField actual) = 0
      rw [equations_zero_iff]
      simp)
  simp only [answer]
  exact run_preserves_edit choose observe 126 _ _
    (GCM64RetainedEdit.scan_edit_valid window observe index answer)

theorem recover_bad_event_empty (choose : CertifiedChooser)
    (observations : GF128Bit.Word → Nat → Bool)
    (correct : ∀ actual, Correct actual (observations actual)) :
    {actual | (recover choose (observations actual)).report.answer ≠ some actual ∨
      ¬GCM64RetainedEdit.Valid (observations actual)
        (recover choose (observations actual)).lastEdit} = ∅ := by
  ext actual
  simp only [Set.mem_ofPred_eq, Set.mem_empty_iff_false, iff_false,
    not_or, not_not]
  exact ⟨recover_correct choose actual _ (correct actual),
    recover_valid_edit choose actual _ (correct actual)⟩

end Cryptopals.GCM64CertifiedWindowController64
