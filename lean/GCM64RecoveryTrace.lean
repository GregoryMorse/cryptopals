import GCM64OptimizedController

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Retain the active inputs of the finite recovery controller. A failed
scan still counts as its one attempted round, matching `run`. -/
namespace Cryptopals.GCM64OptimizedController

open GCM64CandidateBasis GCM64ControllerRows GCM64OptimizedSelection

def runInputs (observe : Nat → Bool) : Nat → List Nat → List (List Nat)
  | 0, _ => []
  | fuel + 1, rows =>
      if active : 2 ≤ count rows then
        let window := select rows active (preference rows active)
        let searched := scan window observe
        match searched.answer with
        | none => [rows]
        | some index =>
            let next := canonical
              (appendSuffix rows window.proposal.level (emitted window index))
            rows :: runInputs observe fuel next
      else []

theorem runInputs_active (observe : Nat → Bool) (fuel : Nat)
    (rows : List Nat) :
    ∀ visited ∈ runInputs observe fuel rows, 2 ≤ count visited := by
  induction fuel generalizing rows with
  | zero => simp [runInputs]
  | succ fuel ih =>
      by_cases active : 2 ≤ count rows
      · simp only [runInputs, active, dite_true]
        set window := select rows active (preference rows active)
        cases answer : (scan window observe).answer with
        | none => simpa [answer] using active
        | some index =>
            simp only [List.mem_cons]
            intro visited member
            rcases member with rfl | tail
            · exact active
            · exact ih _ visited tail
      · simp [runInputs, active]

theorem runInputs_length (observe : Nat → Bool) (fuel : Nat)
    (rows : List Nat) :
    (runInputs observe fuel rows).length = (run observe fuel rows).rounds := by
  induction fuel generalizing rows with
  | zero => simp [runInputs, run, GCM64FiniteController.terminal_rounds]
  | succ fuel ih =>
      by_cases active : 2 ≤ count rows
      · simp only [runInputs, run, active, dite_true]
        set window := select rows active (preference rows active)
        cases answer : (scan window observe).answer with
        | none => simp
        | some index =>
            simp only [List.length_cons]
            exact congrArg Nat.succ (ih _)
      · simp [runInputs, run, active,
          GCM64FiniteController.terminal_rounds]

def recoveryInputs (observe : Nat → Bool) : List (List Nat) :=
  runInputs observe 127 (canonical [])

theorem recoveryInputs_length_le_127 (observe : Nat → Bool) :
    (recoveryInputs observe).length ≤ 127 := by
  rw [recoveryInputs, runInputs_length]
  exact recover_round_cap observe

theorem recoveryInputs_counts (observe : Nat → Bool) :
    ∀ visited ∈ recoveryInputs observe,
      2 ≤ count visited ∧ count visited ≤ 128 := by
  intro visited member
  constructor
  · exact runInputs_active observe 127 (canonical []) visited member
  · exact count_le visited

theorem recoveryInput_count_bounds (observe : Nat → Bool)
    (round : Fin (recoveryInputs observe).length) :
    2 ≤ count ((recoveryInputs observe).get round) ∧
      count ((recoveryInputs observe).get round) ≤ 128 :=
  recoveryInputs_counts observe _ (List.get_mem _ _)

end Cryptopals.GCM64OptimizedController
