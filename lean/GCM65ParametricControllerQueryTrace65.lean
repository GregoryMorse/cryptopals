import GCM65ControllerQueryTrace65
import GCM64ParametricRecovery

set_option autoImplicit false
set_option maxRecDepth 10000

/-! The exact mathematical query trace for any certified window policy.
This includes the source selector once its certificate correspondence is
established. Consecutive XORs are precisely the inputs to the bounded
reference-cache cost model. -/
namespace Cryptopals.GCM65ParametricControllerQueryTrace65

open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCM64OptimizedController
open Cryptopals.GCM64OptimizedSelection
open Cryptopals.GCM64TerminalReadout
open Cryptopals.GCM64ParametricRecovery
open Cryptopals.GCM65ControllerQueryTrace65
open Cryptopals.GCM65OracleCacheWork65

def runQueriesWith (choose : WindowChoice) (observe : Nat -> Bool) :
    Nat -> List Nat -> List Nat
  | 0, rows => terminalQueries rows
  | fuel + 1, rows =>
      if active : 2 <= count rows then
        let window := choose rows active
        let searched := scan window observe
        match searched.answer with
        | none => scanQueries window observe
        | some index =>
            let next := canonical
              (appendSuffix rows window.proposal.level (emitted window index))
            scanQueries window observe ++ runQueriesWith choose observe fuel next
      else terminalQueries rows

theorem run_queries_with_length (choose : WindowChoice)
    (observe : Nat -> Bool) (fuel : Nat) (rows : List Nat) :
    (runQueriesWith choose observe fuel rows).length =
      (runWith choose observe fuel rows).queries := by
  induction fuel generalizing rows with
  | zero =>
      simpa [runQueriesWith, runWith] using terminal_queries_length rows observe
  | succ fuel ih =>
      by_cases active : 2 <= count rows
      . simp only [runQueriesWith, runWith, active, dite_true]
        set window := choose rows active
        cases answer : (scan window observe).answer with
        | none => simpa using scan_queries_length window observe
        | some index =>
            simp only [List.length_append]
            rw [scan_queries_length, ih]
      . simpa [runQueriesWith, runWith, active] using
          terminal_queries_length rows observe

def recoveryQueriesWith (choose : WindowChoice)
    (observe : Nat -> Bool) : List Nat :=
  runQueriesWith choose observe 127 (canonical [])

theorem recovery_queries_with_length (choose : WindowChoice)
    (observe : Nat -> Bool) :
    (recoveryQueriesWith choose observe).length =
      (recoverWith choose observe).queries := by
  exact run_queries_with_length choose observe 127 (canonical [])

def recoveryDeltasWith (choose : WindowChoice)
    (observe : Nat -> Bool) : List (BitVec 2176) :=
  deltasFrom 0 (recoveryQueriesWith choose observe)

theorem recovery_deltas_with_length (choose : WindowChoice)
    (observe : Nat -> Bool) :
    (recoveryDeltasWith choose observe).length =
      (recoverWith choose observe).queries := by
  rw [recoveryDeltasWith, deltas_from_length,
    recovery_queries_with_length]

theorem python_parametric_oracle_bit_cap (choose : WindowChoice)
    (observe : Nat -> Bool) :
    initialEffectBitUnits +
      pythonOracleBitUnits (recoveryDeltasWith choose observe) <=
      338605362869504 := by
  apply python_oracle_with_initialization_cap
  rw [recovery_deltas_with_length]
  exact recoverWith_query_cap choose observe

theorem csharp_parametric_oracle_bit_cap (choose : WindowChoice)
    (observe : Nat -> Bool) :
    initialEffectBitUnits +
      csharpOracleBitUnits (recoveryDeltasWith choose observe) <=
      102149875692800 := by
  apply csharp_oracle_with_initialization_cap
  rw [recovery_deltas_with_length]
  exact recoverWith_query_cap choose observe

end Cryptopals.GCM65ParametricControllerQueryTrace65
