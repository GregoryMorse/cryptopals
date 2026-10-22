import Rsa39CompositeRun

/-!
A passing final second-factor witness completes an actual eighty-answer
origin even when the key controller immediately discards that factor on a
failed pair test. The origin is reconstructed from the pre-step log and
the actual byte-interpreter answer, not a retained post-step factor.
-/

namespace Cryptopals.Rsa39SecondFinalOrigin

open Cryptopals.Rsa39CompositeRun
open Cryptopals.Rsa39AcceptedComposite
open Cryptopals.Rsa39WitnessOrigin
open Cryptopals.Rsa39KeyWitnessLog
open Cryptopals.Rsa39WitnessLog
open Cryptopals.Rsa39WitnessRun
open Cryptopals.Rsa39ReportedPassingSlots
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39ScheduledTrace

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

theorem second_live_witness_log (answers : List (Option Nat))
    (round firstWord trial word passed : Nat)
    (hPhase : keyPhaseAt witnessPass answers = .second round firstWord (.witness trial word passed)) :
    ∃ firstValues values : List Nat,
      loggedKeyAt answers = .second round firstWord firstValues (.witness trial word values) ∧
      values.length = passed ∧ CompleteWitnesses firstWord firstValues ∧
      GoodLog (.witness trial word values) ∧
      SecondLive round firstWord firstValues trial word values answers := by
  have hErase := eraseKey_loggedAt answers
  rw [hPhase] at hErase
  have hGood := goodKey_loggedAt answers
  have hOrigin := originKey_loggedAt answers
  cases hLogged : loggedKeyAt answers with
  | first r prime => simp [eraseKey, hLogged] at hErase
  | second r first firstValues prime =>
      simp only [hLogged, eraseKey, KeyPhase.second.injEq] at hErase
      obtain ⟨hRound, hFirst, hPrime⟩ := hErase
      subst r
      subst first
      cases prime with
      | candidate t => simp [erase] at hPrime
      | witness t w values =>
          simp only [erase, PrimePhase.witness.injEq] at hPrime
          obtain ⟨hTrial, hWord, hLength⟩ := hPrime
          subst t
          subst w
          rw [hLogged] at hGood hOrigin
          exact ⟨firstValues, values, rfl, hLength, hGood.1, hGood.2, hOrigin.2⟩
      | found w values => simp [erase] at hPrime
      | aborted => simp [erase] at hPrime
  | recheckFirst r p pv q qv used => simp [eraseKey, hLogged] at hErase
  | recheckSecond r p pv q qv used => simp [eraseKey, hLogged] at hErase
  | found p pv q qv => simp [eraseKey, hLogged] at hErase
  | aborted => simp [eraseKey, hLogged] at hErase

theorem second_final_completed_origin
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) (steps : Nat)
    (round : RoundIndex) (firstWord : Nat) (trial : CandidateIndex) (word value : Nat)
    (hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .second round.val firstWord (.witness trial.val word 79))
    (hSome : (sampleLoop (candidateWord word - 3) 128 (fun index => bytes index ω) 256
      (runStateAt witnessPass (fun index => bytes index ω) steps).cursor).1 = some value)
    (hPass : witnessPass (candidateWord word) (2 + value) = true) :
    CompletedOrigin
      (runStateAt witnessPass (fun index => bytes index ω) (steps + 1)).answers word := by
  let answers := (runStateAt witnessPass (fun index => bytes index ω) steps).answers
  obtain ⟨firstValues, values, _, hLength, _, hGood, hLive⟩ :=
    second_live_witness_log answers round.val firstWord trial.val word 79 hPhase
  have hTrial : trial.val < 131072 := trial.isLt
  have hTag : tagKey witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps) =
        some (.inl (round, (⟨1, by decide⟩ : SideIndex), trial, ⟨80, by decide⟩),
          witnessSpec (candidateWord word)) := by
    simp [tagKey, hPhase, callOfKeyPhase, primeCallOfPhase, round.isLt, hTrial]
  have hNext := (tagged_step_result bytes ω steps
    (.inl (round, (⟨1, by decide⟩ : SideIndex), trial, ⟨80, by decide⟩))
    (witnessSpec (candidateWord word)) value hTag (by simpa only [witnessSpec] using hSome)).1
  obtain ⟨prior, hAnswers, hStart⟩ := hLive
  have hOrigin : SecondOrigin round.val firstWord firstValues word (values ++ [value])
      (runStateAt witnessPass (fun index => bytes index ω) (steps + 1)).answers := by
    refine ⟨trial.val, prior, [], ?_, hStart⟩
    rw [hNext]
    change answers ++ [some value] = _
    rw [hAnswers]
    simp only [List.map_append, List.map_singleton, List.append_nil, List.append_assoc]
  have hComplete : CompleteWitnesses word (values ++ [value]) :=
    ⟨by simp [hLength], allPass_append word values value hGood.2.1 hPass, hGood.2.2⟩
  exact Or.inr ⟨round.val, firstWord, firstValues, values ++ [value], hOrigin, hComplete⟩

theorem second_final_composite_has_run
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) (steps : Nat)
    (round : RoundIndex) (firstWord : Nat) (trial : CandidateIndex) (word value : Nat)
    (hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .second round.val firstWord (.witness trial.val word 79))
    (hSome : (sampleLoop (candidateWord word - 3) 128 (fun index => bytes index ω) 256
      (runStateAt witnessPass (fun index => bytes index ω) steps).cursor).1 = some value)
    (hPass : witnessPass (candidateWord word) (2 + value) = true)
    (hComposite : ¬Nat.Prime (candidateWord word)) : EverCompositeRun bytes ω := by
  have hOrigin := second_final_completed_origin bytes ω steps round firstWord trial word value hPhase hSome hPass
  obtain ⟨r, side, candidate, hRun⟩ := completed_origin_has_passing_run bytes ω (steps + 1) word hOrigin
  exact ⟨r, side, candidate, word, hComposite, hRun⟩

end Cryptopals.Rsa39SecondFinalOrigin
