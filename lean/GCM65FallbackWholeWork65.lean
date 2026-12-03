import GCM65ResidualLoopWork65
import GCM65SourceControlWork65
import GCM65FallbackDependencyWork65
import GCM65SignatureRankSourceJoin65
import GCM65FastWindowWork65

set_option autoImplicit false

/-! One certified-policy trace pays every fallback selection and control
category. Each per-round matrix/certificate array is the source-shaped
array for that round; its dimensions are explicit proof obligations. -/
namespace Cryptopals.GCM65FallbackWholeWork65

open Cryptopals.GCM64ParametricRecovery
open Cryptopals.GCM64ParametricRecoveryTrace
open Cryptopals.GCM65SourceChooser65
open Cryptopals.GCM65ParametricFallbackVisits65
open Cryptopals.GCM65ExplicitSpanWork65
open Cryptopals.GCM65FallbackSignatureVisits65
open Cryptopals.GCM65FallbackDependencyWork65
open Cryptopals.GCM65FallbackSolveWork65
open Cryptopals.GCM65FallbackSolveControllerJoin65
open Cryptopals.GCM65ResidualLoopWork65
open Cryptopals.GCM65HomogeneousCertificateWork65
open Cryptopals.GCM65SourceControlWork65
open Cryptopals.GCM65SignatureRankSourceJoin65
open Cryptopals.GCM65SignatureRankWork65
open Cryptopals.GCM65FastWindowWork65

abbrev Policy (preferred : Preferred) : WindowChoice := choose preferred
abbrev Rounds (preferred : Preferred) (observe : Nat -> Bool) : Nat :=
  (recoveryInputsWith (Policy preferred) observe).length
abbrev Counts (preferred : Preferred) (observe : Nat -> Bool) :
    Fin (Rounds preferred observe) -> Nat :=
  candidateCount (Policy preferred) observe

def fallbackBitUnits (preferred : Preferred) (observe : Nat -> Bool)
    (rowCounts : Fin (Rounds preferred observe) -> Fin 2 -> Nat)
    (matrix values : (round : Fin (Rounds preferred observe)) ->
      (attempt : Fin 2) -> Fin (rowCounts round attempt) -> Nat)
    (signatures : Fin (Rounds preferred observe) -> Fin 2 -> List Nat)
    (certRows certRanks certVectors basisCounts :
      Fin (Rounds preferred observe) -> Fin 2 -> Nat)
    (rankMatrix : (round : Fin (Rounds preferred observe)) ->
      (attempt : Fin 2) ->
      Fin (sourceAttemptWidth (Counts preferred observe round) attempt) -> Nat) : Nat :=
  let rounds := Rounds preferred observe
  let counts := Counts preferred observe
  fallbackDependencyBitUnits rounds counts +
  fallbackSolveBudget rounds counts (fun round => preferredForced (counts round)) +
  residualBitUnits (Policy preferred) observe rowCounts matrix values signatures +
  allCertificateCallBitUnits rounds certRows certRanks certVectors +
  manualSpanLookupBitUnits rounds basisCounts +
  allFastWindowBitUnits rounds counts basisCounts +
  csharpTotal
    (fun round attempt => sourceAttemptWidth (counts round) attempt)
    (fun round attempt => residualRowCount (counts round) attempt)
    rankMatrix +
  sourceControlBitUnits (recoverWith (Policy preferred) observe).queries rounds

theorem fallback_bit_units_cap (preferred : Preferred) (observe : Nat -> Bool)
    (rowCounts : Fin (Rounds preferred observe) -> Fin 2 -> Nat)
    (matrix values : (round : Fin (Rounds preferred observe)) ->
      (attempt : Fin 2) -> Fin (rowCounts round attempt) -> Nat)
    (signatures : Fin (Rounds preferred observe) -> Fin 2 -> List Nat)
    (certRows certRanks certVectors basisCounts :
      Fin (Rounds preferred observe) -> Fin 2 -> Nat)
    (rankMatrix : (round : Fin (Rounds preferred observe)) ->
      (attempt : Fin 2) ->
      Fin (sourceAttemptWidth (Counts preferred observe round) attempt) -> Nat)
    (certRowsBound : forall round attempt, certRows round attempt <= 3968)
    (certRanksBound : forall round attempt, certRanks round attempt <= 2176)
    (certVectorsBound : forall round attempt, certVectors round attempt <= 2176)
    (certNullity : forall round attempt,
      certRanks round attempt + certVectors round attempt = 2176)
    (basisBound : forall round attempt, basisCounts round attempt <= 2176) :
    fallbackBitUnits preferred observe rowCounts matrix values signatures
      certRows certRanks certVectors basisCounts rankMatrix <=
        1285000000000000 := by
  let choice := Policy preferred
  let rounds := Rounds preferred observe
  let counts := Counts preferred observe
  have roundBound := recoveryInputsWith_length_le_127 choice observe
  have countBound (round : Fin rounds) : counts round <= 128 :=
    (candidate_count_bounds choice observe round).2
  have countPositive (round : Fin rounds) : 0 < counts round :=
    (candidate_count_bounds choice observe round).1
  have dependencies := fallback_dependency_bit_units_cap rounds counts
    roundBound countBound
  have solves := fallback_solve_budget_cap rounds counts
    (fun round => preferredForced (counts round)) roundBound countBound
    (fun round => preferred_forced_le_31 (counts round))
  have residual := residual_bit_units_cap choice observe
    rowCounts matrix values signatures
  have certificates := all_certificate_call_bit_units_cap rounds
    certRows certRanks certVectors roundBound certRowsBound certRanksBound
    certVectorsBound certNullity
  have spanLookup := manual_span_lookup_bit_units_cap rounds basisCounts
    roundBound basisBound
  have fastWindow := all_fast_window_bit_units_cap rounds counts basisCounts
    roundBound countPositive countBound basisBound
  have signatureRank := csharp_source_signature_rank_cap counts rankMatrix
    roundBound countPositive countBound
  have control := source_control_bit_units_cap
    (recoverWith choice observe).queries rounds
    (source_policy_query_cap preferred observe) roundBound
  have subtotal :
      fallbackDependencyBitUnits rounds counts +
      fallbackSolveBudget rounds counts (fun round => preferredForced (counts round)) +
      residualBitUnits choice observe rowCounts matrix values signatures +
      allCertificateCallBitUnits rounds certRows certRanks certVectors +
      manualSpanLookupBitUnits rounds basisCounts +
      allFastWindowBitUnits rounds counts basisCounts +
      csharpTotal
        (fun round attempt => sourceAttemptWidth (counts round) attempt)
        (fun round attempt => residualRowCount (counts round) attempt)
        rankMatrix +
      sourceControlBitUnits (recoverWith choice observe).queries rounds <=
        1285000000000000 := by omega
  simpa only [fallbackBitUnits, Policy, Rounds, Counts] using subtotal

end Cryptopals.GCM65FallbackWholeWork65
