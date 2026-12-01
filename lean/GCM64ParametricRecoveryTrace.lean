import GCM64ParametricRecovery

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Active input trace of any certified-window recovery policy. The trace
records a failed search as one attempted round, matching `runWith`. -/
namespace Cryptopals.GCM64ParametricRecoveryTrace

open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCM64OptimizedController
open Cryptopals.GCM64ParametricRecovery
open Cryptopals.GCM64TerminalReadout

def runInputsWith (choose : WindowChoice) (observe : Nat → Bool) :
    Nat → List Nat → List (List Nat)
  | 0, _ => []
  | fuel + 1, rows =>
      if active : 2 ≤ count rows then
        let window := choose rows active
        let searched := scan window observe
        match searched.answer with
        | none => [rows]
        | some index =>
            let next := canonical
              (appendSuffix rows window.proposal.level (emitted window index))
            rows :: runInputsWith choose observe fuel next
      else []

theorem runInputsWith_active (choose : WindowChoice)
    (observe : Nat → Bool) (fuel : Nat) (rows : List Nat) :
    ∀ visited ∈ runInputsWith choose observe fuel rows,
      2 ≤ count visited := by
  induction fuel generalizing rows with
  | zero => simp [runInputsWith]
  | succ fuel ih =>
      by_cases active : 2 ≤ count rows
      · simp only [runInputsWith, active, dite_true]
        set window := choose rows active
        cases answer : (scan window observe).answer with
        | none => simpa [answer] using active
        | some index =>
            simp only [List.mem_cons]
            intro visited member
            rcases member with rfl | tail
            · exact active
            · exact ih _ visited tail
      · simp [runInputsWith, active]

theorem runInputsWith_length (choose : WindowChoice)
    (observe : Nat → Bool) (fuel : Nat) (rows : List Nat) :
    (runInputsWith choose observe fuel rows).length =
      (runWith choose observe fuel rows).rounds := by
  induction fuel generalizing rows with
  | zero =>
      simp [runInputsWith, runWith,
        GCM64FiniteController.terminal_rounds]
  | succ fuel ih =>
      by_cases active : 2 ≤ count rows
      · simp only [runInputsWith, runWith, active, dite_true]
        set window := choose rows active
        cases answer : (scan window observe).answer with
        | none => simp
        | some index =>
            simp only [List.length_cons]
            exact congrArg Nat.succ (ih _)
      · simp [runInputsWith, runWith, active,
          GCM64FiniteController.terminal_rounds]

def recoveryInputsWith (choose : WindowChoice)
    (observe : Nat → Bool) : List (List Nat) :=
  runInputsWith choose observe 127 (canonical [])

theorem recoveryInputsWith_length_le_127 (choose : WindowChoice)
    (observe : Nat → Bool) :
    (recoveryInputsWith choose observe).length ≤ 127 := by
  rw [recoveryInputsWith, runInputsWith_length]
  exact recoverWith_round_cap choose observe

theorem recoveryInputsWith_counts (choose : WindowChoice)
    (observe : Nat → Bool) :
    ∀ visited ∈ recoveryInputsWith choose observe,
      2 ≤ count visited ∧ count visited ≤ 128 := by
  intro visited member
  constructor
  · exact runInputsWith_active choose observe 127 (canonical [])
      visited member
  · exact count_le visited

theorem recoveryInputWith_count_bounds (choose : WindowChoice)
    (observe : Nat → Bool)
    (round : Fin (recoveryInputsWith choose observe).length) :
    2 ≤ count ((recoveryInputsWith choose observe).get round) ∧
      count ((recoveryInputsWith choose observe).get round) ≤ 128 :=
  recoveryInputsWith_counts choose observe _ (List.get_mem _ _)

end Cryptopals.GCM64ParametricRecoveryTrace
