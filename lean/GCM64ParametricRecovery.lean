import GCM64OptimizedController

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Recovery does not depend on the deterministic preference/fallback
implementation of `select`. Any certified window at each active state gives
the same all-state correctness and resource caps. This is the mathematical
interface for source selectors whose internal basis/order differs. -/
namespace Cryptopals.GCM64ParametricRecovery

open GF128Rabin
open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCM64ControllerRows
open Cryptopals.GCM64OptimizedSelection
open Cryptopals.GCM64OptimizedController
open Cryptopals.GCM64TerminalReadout

abbrev WindowChoice :=
  ∀ (rows : List Nat), 2 ≤ count rows → Window rows

def runWith (choose : WindowChoice) (observe : Nat → Bool) :
    Nat → List Nat → Report
  | 0, rows => terminal rows observe
  | fuel + 1, rows =>
      if active : 2 ≤ count rows then
        let window := choose rows active
        let searched := scan window observe
        match searched.answer with
        | none => ⟨none, searched.queries, 1⟩
        | some index =>
            let next := canonical
              (appendSuffix rows window.proposal.level (emitted window index))
            let tail := runWith choose observe fuel next
            ⟨tail.answer, searched.queries + tail.queries, tail.rounds + 1⟩
      else terminal rows observe

theorem runWith_bounds (choose : WindowChoice) (observe : Nat → Bool)
    (fuel : Nat) (rows : List Nat) :
    (runWith choose observe fuel rows).queries ≤ fuel * 131071 + 1 ∧
      (runWith choose observe fuel rows).rounds ≤ fuel := by
  induction fuel generalizing rows with
  | zero =>
      exact ⟨terminal_query_cap rows observe,
        by simp [runWith, GCM64FiniteController.terminal_rounds]⟩
  | succ fuel ih =>
      rw [runWith]
      split
      · rename_i active
        set window := choose rows active
        have cap := scan_query_cap window observe
        cases answer : (scan window observe).answer with
        | none => simp only [answer]; constructor <;> omega
        | some index =>
            simp only [answer]
            have tail := ih (canonical
              (appendSuffix rows window.proposal.level (emitted window index)))
            constructor <;> omega
      · have cap := terminal_query_cap rows observe
        have rounds := GCM64FiniteController.terminal_rounds rows observe
        constructor <;> omega

theorem runWith_correct (choose : WindowChoice) (observe : Nat → Bool)
    (actual : GF128Bit.Word) (correct : Correct actual observe)
    (fuel : Nat) (rows : List Nat)
    (retained : wordToField actual ∈ LinearMap.ker (equations rows))
    (enough : count rows ≤ fuel + 1) :
    (runWith choose observe fuel rows).answer = some actual := by
  induction fuel generalizing rows with
  | zero => exact terminal_correct rows observe actual correct retained enough
  | succ fuel ih =>
      by_cases active : 2 ≤ count rows
      · rw [runWith, dite_eq_left active]
        set window := choose rows active
        obtain ⟨index, result, _, _, preserved, decrease⟩ :=
          scan_correct window actual observe correct retained
        have nextRetained : wordToField actual ∈ LinearMap.ker
            (equations (canonical
              (appendSuffix rows window.proposal.level (emitted window index)))) := by
          rwa [canonical_kernel]
        have nextBound : count (canonical
            (appendSuffix rows window.proposal.level (emitted window index))) ≤
              fuel + 1 := by
          rw [canonical_count]
          omega
        have next := ih _ nextRetained nextBound
        simpa only [result] using next
      · simpa only [runWith, active, dite_false] using
          terminal_correct rows observe actual correct retained
            (show count rows ≤ 1 by omega)

def recoverWith (choose : WindowChoice) (observe : Nat → Bool) : Report :=
  runWith choose observe 127 (canonical [])

theorem recoverWith_correct (choose : WindowChoice)
    (actual : GF128Bit.Word) (observe : Nat → Bool)
    (correct : Correct actual observe) :
    (recoverWith choose observe).answer = some actual := by
  apply runWith_correct choose observe actual correct 127 (canonical [])
  · rw [canonical_kernel]
    change equations [] (wordToField actual) = 0
    rw [equations_zero_iff]
    simp
  · exact count_le _

theorem recoverWith_query_cap (choose : WindowChoice)
    (observe : Nat → Bool) :
    (recoverWith choose observe).queries ≤ 16646018 :=
  (runWith_bounds choose observe 127 (canonical [])).1

theorem recoverWith_round_cap (choose : WindowChoice)
    (observe : Nat → Bool) :
    (recoverWith choose observe).rounds ≤ 127 :=
  (runWith_bounds choose observe 127 (canonical [])).2

theorem recoverWith_bad_event_empty (choose : WindowChoice)
    (observations : GF128Bit.Word → Nat → Bool)
    (correct : ∀ actual, Correct actual (observations actual)) :
    {actual | (recoverWith choose (observations actual)).answer ≠ some actual} = ∅ := by
  ext actual
  simp only [Set.mem_ofPred_eq, Set.mem_empty_iff_false, iff_false, not_not]
  exact recoverWith_correct choose actual (observations actual) (correct actual)

end Cryptopals.GCM64ParametricRecovery
