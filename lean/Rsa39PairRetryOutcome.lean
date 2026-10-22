import Rsa39SecondFinalOrigin
import Rsa39SourceFirstHit
import Rsa39CertifiedBadPairs

/-!
Every actual rejected pair either gives a certified bad first-hit pair or
has an actual eighty-witness composite run. This covers the second factor
before it is discarded by the retry transition.
-/

namespace Cryptopals.Rsa39PairRetryOutcome

open Cryptopals.Rsa39SecondFinalOrigin
open Cryptopals.Rsa39CompositeRun
open Cryptopals.Rsa39AcceptedComposite
open Cryptopals.Rsa39SourceFirstHit
open Cryptopals.Rsa39CertifiedBadPairs
open Cryptopals.Rsa39PairHistoryEvent
open Cryptopals.Rsa39FirstHitPairLaw
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39SourceCursor
open Cryptopals.Rsa39ScheduledTrace

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

theorem second_final_rejected_pair_outcome
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) (steps : Nat)
    (round : RoundIndex) (firstWord : Nat) (trial : CandidateIndex) (word value : Nat)
    (hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .second round.val firstWord (.witness trial.val word 79))
    (hSome : (sampleLoop (candidateWord word - 3) 128 (fun index => bytes index ω) 256
      (runStateAt witnessPass (fun index => bytes index ω) steps).cursor).1 = some value)
    (hPass : witnessPass (candidateWord word) (2 + value) = true)
    (hReject : pairReady firstWord word ≠ true) :
    ω ∈ BadHitPairOn bytes round certifiedBadPairs Set.univ ∨ EverCompositeRun bytes ω := by
  by_cases hFirst : Nat.Prime (candidateWord firstWord)
  · by_cases hSecond : Nat.Prime (candidateWord word)
    · obtain ⟨_, _, _, _, hFirstComplete, hGood, _⟩ := second_live_witness_log
        (runStateAt witnessPass (fun index => bytes index ω) steps).answers
        round.val firstWord trial.val word 79 hPhase
      have hFirstCore := screened_prime_core_eligible firstWord hFirst hFirstComplete.2.2
      have hSecondCore := screened_prime_core_eligible word hSecond hGood.2.2
      have hBad := rejected_pair_mem_bad firstWord word hFirstCore hSecondCore hReject
      have hHits := second_witness_pair_firstHits bytes ω steps round firstWord trial.val word 79 hPhase
      exact Or.inl (Set.mem_iUnion.mpr ⟨⟨(coreOfWord firstWord, coreOfWord word), hBad⟩, hHits⟩)
    · exact Or.inr (second_final_composite_has_run bytes ω steps round firstWord trial word value
        hPhase hSome hPass hSecond)
  · apply Or.inr
    apply retained_composite_has_run bytes ω
    exact ⟨steps, firstWord, by simp only [hPhase, AcceptedFactor], hFirst⟩

theorem called_second_found_rejection_outcome
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω) (steps : Nat)
    (round : RoundIndex) (firstWord word : Nat) (prime : PrimePhase) (call : PrimeCall)
    (hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .second round.val firstWord prime)
    (hCall : primeCallOfPhase prime = some call)
    (hFound : primePhaseStep witnessPass prime
      (sampleLoop call.2.2.bound call.2.2.width (fun index => bytes index ω) 256
        (runStateAt witnessPass (fun index => bytes index ω) steps).cursor).1 = .found word)
    (hReject : pairReady firstWord word ≠ true) :
    ω ∈ BadHitPairOn bytes round certifiedBadPairs Set.univ ∨ EverCompositeRun bytes ω := by
  cases prime with
  | candidate trial =>
      simp only [primePhaseStep] at hFound
      cases hResult : (sampleLoop call.2.2.bound call.2.2.width (fun index => bytes index ω) 256
        (runStateAt witnessPass (fun index => bytes index ω) steps).cursor).1 with
      | none => simp only [hResult] at hFound; cases hFound
      | some candidate =>
          simp only [hResult] at hFound
          by_cases hScreen : candidateScreen (candidateWord candidate) = true
          · rw [ite_eq_left hScreen] at hFound; cases hFound
          · rw [ite_eq_right hScreen] at hFound; cases hFound
  | witness trial candidate passed =>
      simp only [primeCallOfPhase] at hCall
      split_ifs at hCall with hTrial hPassed
      cases hCall
      change primePhaseStep witnessPass (.witness trial candidate passed)
        (sampleLoop (candidateWord candidate - 3) 128 (fun index => bytes index ω) 256
          (runStateAt witnessPass (fun index => bytes index ω) steps).cursor).1 = .found word at hFound
      cases hResult : (sampleLoop (candidateWord candidate - 3) 128 (fun index => bytes index ω) 256
          (runStateAt witnessPass (fun index => bytes index ω) steps).cursor).1 with
      | none => simp only [hResult, primePhaseStep] at hFound; cases hFound
      | some value =>
          rw [hResult] at hFound
          simp only [primePhaseStep] at hFound
          by_cases hAccepted : witnessAccepted witnessPass (candidateWord candidate) (some value) = true
          · rw [ite_eq_left hAccepted] at hFound
            by_cases hLast : passed + 1 = 80
            · rw [ite_eq_left hLast] at hFound
              have hWord : candidate = word := PrimePhase.found.inj hFound
              subst candidate
              have hPassed79 : passed = 79 := by omega
              subst passed
              exact second_final_rejected_pair_outcome bytes ω steps round firstWord ⟨trial, hTrial⟩ word value
                hPhase hResult hAccepted hReject
            · rw [ite_eq_right hLast] at hFound; cases hFound
          · rw [ite_eq_right hAccepted] at hFound; cases hFound
  | found candidate => simp [primeCallOfPhase] at hCall
  | aborted => simp [primeCallOfPhase] at hCall

end Cryptopals.Rsa39PairRetryOutcome
