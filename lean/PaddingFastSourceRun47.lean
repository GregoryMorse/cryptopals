import PaddingFastSourceChoice47

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingFastSourceRun47

open Cryptopals.PaddingOracleSourceTrace
open Cryptopals.PaddingIntervals
open Cryptopals.PaddingSourceController
open Cryptopals.PaddingFastSourceSingle47
open Cryptopals.PaddingFastSourceChoice47

/-- Whole-run output without the list of skipped empty quotient windows. -/
structure CompactReport where
  state : State
  answer : Option Int
  calls : Nat
  rangeCounts : Nat
  invalidHit : Bool
deriving DecidableEq, Repr

def compactNextState (modulus b : Int) (state : State)
    (selection : Compact) (hit : Int) : State :=
  let after := PaddingOracleHostMerge.refine state.intervals hit modulus b
  ⟨after, some hit, state.queries + selection.calls,
    max state.maximum after.length⟩

theorem compact_next_state_eq_source (modulus b : Int) (state : State)
    (compact : Compact) (original : PaddingSourceSingle.Search) (hit : Int)
    (sameCalls : compact.calls = original.calls) :
    compactNextState modulus b state compact hit =
      nextState state (selectedStep modulus b state original hit) := by
  simp [compactNextState, nextState, selectedStep, sameCalls]

/-- The source controller's branch and budget structure with compact choices.
    The nonempty interval state is retained; only historical Band lists vanish. -/
def compactRun (oracle : Int → Bool) (modulus b : Int)
    (state : State) (fuel : Nat) : CompactReport :=
  match readout state.intervals with
  | some value => ⟨state, some value, 0, 0, false⟩
  | none =>
      match fuel with
      | 0 => ⟨state, none, 0, 0, false⟩
      | budget + 1 =>
          let selection := compactChoose oracle modulus b state (budget + 1)
          match selection.answer with
          | none => ⟨state, none, selection.calls, selection.rangeCounts, false⟩
          | some hit =>
              if _positive : 0 < hit then
                if _progress : 0 < selection.calls then
                  let later := compactRun oracle modulus b
                    (compactNextState modulus b state selection hit)
                    (budget + 1 - selection.calls)
                  {later with
                    calls := selection.calls + later.calls
                    rangeCounts := selection.rangeCounts + later.rangeCounts}
                else ⟨state, none, selection.calls, selection.rangeCounts, true⟩
              else ⟨state, none, selection.calls, selection.rangeCounts, true⟩
termination_by fuel
decreasing_by
  dsimp [selection] at _progress
  omega

/-- The compact controller preserves the old controller's observable state,
    returned value and total number of oracle calls on admitted states. -/
theorem compact_run_state_answer_calls (oracle : Int → Bool) (modulus b : Int)
    (state : State) (fuel : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : StateDomain b state) :
    (compactRun oracle modulus b state fuel).state =
      (run oracle modulus b state fuel).state ∧
    (compactRun oracle modulus b state fuel).answer =
      (run oracle modulus b state fuel).answer ∧
    (compactRun oracle modulus b state fuel).calls =
      (run oracle modulus b state fuel).calls := by
  induction fuel using Nat.strongRecOn generalizing state with
  | ind fuel ih =>
    cases read : readout state.intervals with
    | some value =>
      rw [compactRun.eq_def, run.eq_def, read]
      simp
    | none =>
      cases fuel with
      | zero =>
        rw [compactRun.eq_def, run.eq_def, read]
        simp
      | succ budget =>
        let selection := compactChoose oracle modulus b state (budget + 1)
        let original := choose oracle modulus b state (budget + 1)
        have same := compact_choose_answer_calls oracle modulus b state
          (budget + 1) positiveB positiveModulus domain
        change selection.answer = original.answer ∧
          selection.calls = original.calls at same
        cases observed : original.answer with
        | none =>
          have compactObserved : selection.answer = none := same.1.trans observed
          rw [compactRun.eq_def, run.eq_def, read]
          dsimp only
          rw [compactObserved, observed]
          simp only [PaddingSourceController.stopped]
          exact ⟨True.intro, True.intro, same.2⟩
        | some hit =>
          have compactObserved : selection.answer = some hit := same.1.trans observed
          have selected := choose_spec oracle modulus b state (budget + 1)
          have positiveCalls : 0 < original.calls :=
            (selected.2.2.2 hit observed).2.2
          have compactCalls : 0 < selection.calls := by omega
          have positiveHit := choice_positive oracle modulus b state (budget + 1)
            hit positiveB positiveModulus domain observed
          have nextEq := compact_next_state_eq_source modulus b state
            selection original hit same.2
          have laterDomain := selected_step_domain modulus b state original hit
            domain positiveHit
          rw [← nextEq] at laterDomain
          have later := ih (budget + 1 - selection.calls) (by omega)
            (compactNextState modulus b state selection hit) laterDomain
          rw [compactRun.eq_def, run.eq_def, read]
          dsimp only [selection, original] at *
          simp_all

/-- The complete compact run charges every quotient-range count to an oracle
    call actually made, across all adaptive interval states. -/
theorem compact_run_range_counts_le_calls (oracle : Int → Bool) (modulus b : Int)
    (state : State) (fuel : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : StateDomain b state) :
    (compactRun oracle modulus b state fuel).rangeCounts ≤
      (compactRun oracle modulus b state fuel).calls *
        ((3 * b.toNat).size + 1) := by
  induction fuel using Nat.strongRecOn generalizing state with
  | ind fuel ih =>
    cases read : readout state.intervals with
    | some value =>
      rw [compactRun.eq_def, read]
      simp
    | none =>
      cases fuel with
      | zero =>
        rw [compactRun.eq_def, read]
        simp
      | succ budget =>
        let selection := compactChoose oracle modulus b state (budget + 1)
        have choiceBound := compact_choose_range_counts_le_calls oracle modulus b
          state (budget + 1) positiveB positiveModulus domain
        change selection.rangeCounts ≤ selection.calls *
          ((3 * b.toNat).size + 1) at choiceBound
        cases observed : selection.answer with
        | none =>
          rw [compactRun.eq_def, read]
          dsimp only
          rw [observed]
          exact choiceBound
        | some hit =>
          by_cases positive : 0 < hit
          · by_cases progress : 0 < selection.calls
            · have afterDomain : StateDomain b
                  (compactNextState modulus b state selection hit) := by
                constructor
                · exact refine_domain b modulus hit state.intervals domain.1
                · intro previous found
                  have same : previous = hit := by
                    simpa only [compactNextState, Option.some.injEq] using found.symm
                  subst previous
                  exact positive
              have later := ih (budget + 1 - selection.calls) (by omega)
                (compactNextState modulus b state selection hit) afterDomain
              rw [compactRun.eq_def, read]
              dsimp only [selection] at *
              simp only [observed, dite_eq_left positive, dite_eq_left progress]
              simp only [Nat.add_mul]
              omega
            · rw [compactRun.eq_def, read]
              dsimp only [selection] at *
              simp only [observed, dite_eq_left positive, dite_eq_right progress]
              exact choiceBound
          · rw [compactRun.eq_def, read]
            dsimp only [selection] at *
            simp only [observed, dite_eq_right positive]
            exact choiceBound

theorem compact_run_range_counts_le_fuel (oracle : Int → Bool) (modulus b : Int)
    (state : State) (fuel : Nat)
    (positiveB : 0 < b) (positiveModulus : 0 < modulus)
    (domain : StateDomain b state) :
    (compactRun oracle modulus b state fuel).rangeCounts ≤
      fuel * ((3 * b.toNat).size + 1) := by
  have charged := compact_run_range_counts_le_calls oracle modulus b state fuel
    positiveB positiveModulus domain
  have same := (compact_run_state_answer_calls oracle modulus b state fuel
    positiveB positiveModulus domain).2.2
  have within := (run_spec oracle modulus b state fuel).2.1
  rw [same] at charged
  have scaled := Nat.mul_le_mul_right ((3 * b.toNat).size + 1) within
  omega

/-- A returned value in the compact route is the original message under the
    same source oracle relation used by the source controller. -/
theorem compact_run_recovers (oracle : Int → Bool)
    (message value modulus b : Int) (state : State) (fuel : Nat)
    (messageNonnegative : 0 ≤ message) (positiveModulus : 0 < modulus)
    (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (inside : Cryptopals.PaddingOracleHistory.ContainsAny state.intervals message)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b)
    (found : (compactRun oracle modulus b state fuel).answer = some value) :
    message = value := by
  have same := (compact_run_state_answer_calls oracle modulus b state fuel
    positiveB positiveModulus domain).2.1
  rw [same] at found
  exact run_recovers oracle message value modulus b state fuel
    messageNonnegative positiveModulus positiveB width inside honest found

/-- Under an honest oracle, wrong-or-missing is exactly no answer for the
    compact route. This transports the existing source soundness theorem. -/
theorem compact_run_wrong_or_none_iff (oracle : Int → Bool)
    (message modulus b : Int) (state : State) (fuel : Nat)
    (messageNonnegative : 0 ≤ message) (positiveModulus : 0 < modulus)
    (positiveB : 0 < b) (width : 3 * b ≤ modulus)
    (domain : StateDomain b state)
    (inside : Cryptopals.PaddingOracleHistory.ContainsAny state.intervals message)
    (honest : ∀ multiplier, oracle multiplier = true ↔
      PrefixAccepted (message * multiplier) modulus b) :
    (compactRun oracle modulus b state fuel).answer ≠ some message ↔
      (compactRun oracle modulus b state fuel).answer = none := by
  have same := (compact_run_state_answer_calls oracle modulus b state fuel
    positiveB positiveModulus domain).2.1
  rw [same]
  exact run_wrong_or_none_iff oracle message modulus b state fuel
    messageNonnegative positiveModulus positiveB width inside honest

end Cryptopals.PaddingFastSourceRun47
