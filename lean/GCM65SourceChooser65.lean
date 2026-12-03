import GCM64PackedSolverFallback
import GCM64ParametricRecovery
import GCM65ParametricControllerQueryTrace65

set_option autoImplicit false

/-! Model the source's preferred-or-fixed policy. Any preferred proposal
that passes the finite validator is used; otherwise the computed packed
solver's fixed-prefix fallback supplies a valid window for every active
state. The preferred proposal may vary by state. -/
namespace Cryptopals.GCM65SourceChooser65

open Cryptopals.GCM64CandidateBasis
open Cryptopals.GCM64OptimizedSelection
open Cryptopals.GCM64ParametricRecovery
open Cryptopals.GCM65ParametricControllerQueryTrace65

abbrev Preferred := List Nat -> Option Proposal

def fixedWindow (rows : List Nat) (active : 2 <= count rows) : Window rows :=
  { proposal := Cryptopals.GCM64SourceWindowCertificate.proposal rows
      (Cryptopals.GCM64PackedSolverFallback.solverBasis rows)
    valid := Cryptopals.GCM64PackedSolverFallback.solver_fallback_valid rows active }

def choose (preferred : Preferred) : WindowChoice :=
  fun rows active =>
    match preferred rows with
    | none => fixedWindow rows active
    | some proposal =>
        if checked : validate rows proposal = true then
          { proposal := proposal
            valid := (validate_iff rows proposal).mp checked }
        else fixedWindow rows active

theorem choose_none_is_fixed (preferred : Preferred) (rows : List Nat)
    (active : 2 <= count rows) (none : preferred rows = none) :
    choose preferred rows active = fixedWindow rows active := by
  simp [choose, none]

theorem choose_rejected_is_fixed (preferred : Preferred) (rows : List Nat)
    (active : 2 <= count rows) (proposal : Proposal)
    (candidate : preferred rows = some proposal)
    (rejected : validate rows proposal = false) :
    choose preferred rows active = fixedWindow rows active := by
  simp [choose, candidate, rejected]

theorem choose_accepted (preferred : Preferred) (rows : List Nat)
    (active : 2 <= count rows) (proposal : Proposal)
    (candidate : preferred rows = some proposal)
    (accepted : validate rows proposal = true) :
    (choose preferred rows active).proposal = proposal := by
  simp [choose, candidate, accepted]

theorem source_policy_query_cap (preferred : Preferred)
    (observe : Nat -> Bool) :
    (recoverWith (choose preferred) observe).queries <= 16646018 :=
  recoverWith_query_cap (choose preferred) observe

theorem source_policy_round_cap (preferred : Preferred)
    (observe : Nat -> Bool) :
    (recoverWith (choose preferred) observe).rounds <= 127 :=
  recoverWith_round_cap (choose preferred) observe

theorem source_policy_recovery (preferred : Preferred)
    (actual : GF128Bit.Word) (observe : Nat -> Bool)
    (correct : Cryptopals.GCM64TerminalReadout.Correct actual observe) :
    (recoverWith (choose preferred) observe).answer = some actual :=
  recoverWith_correct (choose preferred) actual observe correct

theorem source_policy_trace_count (preferred : Preferred)
    (observe : Nat -> Bool) :
    (recoveryQueriesWith (choose preferred) observe).length =
      (recoverWith (choose preferred) observe).queries :=
  recovery_queries_with_length (choose preferred) observe

end Cryptopals.GCM65SourceChooser65
