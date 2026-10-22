import Rsa39KeyWitnessLog

/-!
The source key controller enters pair rechecks only after its actual
distinct/full-width `pairReady` test. The property persists to `.found`.
-/

namespace Cryptopals.Rsa39PairReadyTrace

open Cryptopals.Rsa39KeyWitnessLog
open Cryptopals.Rsa39WitnessLog
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39MillerRabinSource

def ReadyKey : LoggedKeyPhase → Prop
  | .recheckFirst _ firstWord _ secondWord _ _ =>
      pairReady firstWord secondWord = true
  | .recheckSecond _ firstWord _ secondWord _ _ =>
      pairReady firstWord secondWord = true
  | .found firstWord _ secondWord _ =>
      pairReady firstWord secondWord = true
  | _ => True

theorem ready_step (phase : LoggedKeyPhase) (result : Option Nat)
    (hReady : ReadyKey phase) :
    ReadyKey (loggedKeyStep phase result) := by
  cases phase with
  | first round prime =>
      cases hNext : loggedStep prime result <;>
        simp [loggedKeyStep, ReadyKey, hNext]
  | second round firstWord firstValues prime =>
      cases hNext : loggedStep prime result with
      | candidate trial =>
          simp [loggedKeyStep, ReadyKey, hNext]
      | witness trial word values =>
          simp [loggedKeyStep, ReadyKey, hNext]
      | found word values =>
          cases hPair : pairReady firstWord word with
          | false =>
              simp only [loggedKeyStep, hNext, hPair, Bool.false_eq_true,
                ite_false, ReadyKey]
          | true =>
              simp only [loggedKeyStep, hNext, hPair,
                ite_true, ReadyKey]
      | aborted => simp [loggedKeyStep, ReadyKey, hNext]
  | recheckFirst round firstWord firstValues secondWord secondValues used =>
      cases result with
      | none => simp [loggedKeyStep, ReadyKey]
      | some value =>
          simp only [loggedKeyStep]
          split_ifs <;> first | exact hReady | trivial
  | recheckSecond round firstWord firstValues secondWord secondValues used =>
      cases result with
      | none => simp [loggedKeyStep, ReadyKey]
      | some value =>
          simp only [loggedKeyStep]
          split_ifs <;> first | exact hReady | trivial
  | found firstWord firstValues secondWord secondValues =>
      simpa [loggedKeyStep] using hReady
  | aborted => simp [loggedKeyStep, ReadyKey]

theorem ready_loggedAt (answers : List (Option Nat)) :
    ReadyKey (loggedKeyAt answers) := by
  unfold loggedKeyAt
  have hFold : ∀ (phase : LoggedKeyPhase)
      (remaining : List (Option Nat)), ReadyKey phase →
        ReadyKey (remaining.foldl loggedKeyStep phase) := by
    intro phase remaining
    induction remaining generalizing phase with
    | nil => simp
    | cons result tail ih =>
        intro hReady
        simp only [List.foldl_cons]
        exact ih _ (ready_step phase result hReady)
  exact hFold (.first 0 (.candidate 0)) answers
    (by simp [ReadyKey])

theorem found_key_pairReady (answers : List (Option Nat))
    (firstWord secondWord : Nat)
    (hFound : keyPhaseAt witnessPass answers =
      .found firstWord secondWord) :
    pairReady firstWord secondWord = true := by
  obtain ⟨firstValues, secondValues, hLogged, _, _⟩ :=
    found_key_has_two_eighty_witness_logs answers firstWord secondWord hFound
  have hReady := ready_loggedAt answers
  rw [hLogged] at hReady
  exact hReady

end Cryptopals.Rsa39PairReadyTrace
