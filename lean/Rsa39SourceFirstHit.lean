import Rsa39KeySearchProgress
import Rsa39ReportedWitnessRun
import Rsa39PairHistoryEvent

/-!
Actual source factors match the first-hit events used in the pair law.
This includes a second factor still in its final witness phase, before a
failed pair test discards it; no retained second-factor record is assumed.
-/

namespace Cryptopals.Rsa39SourceFirstHit

open Cryptopals.Rsa39KeySearchProgress
open Cryptopals.Rsa39PrimeSearchProgress
open Cryptopals.Rsa39FirstHitLaw
open Cryptopals.Rsa39FirstHitPairLaw
open Cryptopals.Rsa39PairHistoryEvent
open Cryptopals.Rsa39CandidatePrefixEvent
open Cryptopals.Rsa39ReportedWitnessRun
open Cryptopals.Rsa39WitnessOrigin
open Cryptopals.Rsa39KeyWitnessLog
open Cryptopals.Rsa39WitnessLog
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39MillerRabinHost
open Cryptopals.Rsa39PrimeBudget
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39ScheduledTrace

set_option maxRecDepth 10000
set_option exponentiation.threshold 1000000

theorem drawRecord_firstHit {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (round : RoundIndex) (side : SideIndex) (trial : CandidateIndex) (word : Nat)
    (hPrefix : MissedPrefix bytes round side trial.val ω)
    (hDraw : DrawRecord bytes ω round side trial word) :
    ω ∈ FirstHitOn bytes round side {coreOfWord word} Set.univ := by
  obtain ⟨choice, hSelected, hSome⟩ := hDraw
  exact Set.mem_iUnion.mpr ⟨trial, Set.mem_iUnion.mpr
    ⟨choice, ⟨hSelected, hPrefix, Set.mem_univ _⟩, word, hSome, Finset.mem_singleton_self _⟩⟩

theorem first_witness_firstHit {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps : Nat) (round : RoundIndex) (trial word passed : Nat)
    (hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .first round.val (.witness trial word passed)) :
    ω ∈ FirstHitOn bytes round ⟨0, by decide⟩ {coreOfWord word} Set.univ := by
  have hProgress := keyProgress_runStateAt bytes ω steps
  rw [hPhase] at hProgress
  have hPrime : PrimeProgress bytes ω round ⟨0, by decide⟩ (.witness trial word passed) := by
    simpa only [KeyProgress, dite_eq_left round.isLt] using hProgress
  obtain ⟨hTrial, hPrefix, hDraw⟩ := hPrime
  exact drawRecord_firstHit bytes ω round ⟨0, by decide⟩ ⟨trial, hTrial⟩ word hPrefix hDraw

theorem second_witness_firstHit {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps : Nat) (round : RoundIndex) (firstWord trial word passed : Nat)
    (hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .second round.val firstWord (.witness trial word passed)) :
    ω ∈ FirstHitOn bytes round ⟨1, by decide⟩ {coreOfWord word} Set.univ := by
  have hProgress := keyProgress_runStateAt bytes ω steps
  rw [hPhase] at hProgress
  have hPrime : PrimeProgress bytes ω round ⟨1, by decide⟩ (.witness trial word passed) := by
    simpa only [KeyProgress, dite_eq_left round.isLt] using hProgress
  obtain ⟨hTrial, hPrefix, hDraw⟩ := hPrime
  exact drawRecord_firstHit bytes ω round ⟨1, by decide⟩ ⟨trial, hTrial⟩ word hPrefix hDraw

theorem first_origin_firstHit {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (final : Nat) (round : RoundIndex) (word : Nat) (values : List Nat)
    (hOrigin : FirstOrigin round.val word values
      (runStateAt witnessPass (fun index => bytes index ω) final).answers)
    (hComplete : CompleteWitnesses word values) :
    ω ∈ FirstHitOn bytes round ⟨0, by decide⟩ {coreOfWord word} Set.univ := by
  obtain ⟨trial, start, _, _, _, _, _, hAnswers, hStart, _, _⟩ :=
    first_origin_source_samples bytes ω final round.val word values hOrigin hComplete
  have hLogged : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) start).answers =
        .first round.val (.witness trial word []) := by rw [hAnswers]; exact hStart
  have hErase := eraseKey_loggedAt
    (runStateAt witnessPass (fun index => bytes index ω) start).answers
  rw [hLogged] at hErase
  apply first_witness_firstHit bytes ω start round trial word 0
  simpa only [eraseKey, erase, List.length_nil] using hErase.symm

theorem second_origin_firstHit {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (final : Nat) (round : RoundIndex) (firstWord word : Nat) (firstValues values : List Nat)
    (hOrigin : SecondOrigin round.val firstWord firstValues word values
      (runStateAt witnessPass (fun index => bytes index ω) final).answers)
    (hComplete : CompleteWitnesses word values) :
    ω ∈ FirstHitOn bytes round ⟨1, by decide⟩ {coreOfWord word} Set.univ := by
  obtain ⟨trial, start, _, _, _, _, _, hAnswers, hStart, _, _⟩ :=
    second_origin_source_samples bytes ω final round.val firstWord word firstValues values hOrigin hComplete
  have hLogged : loggedKeyAt
      (runStateAt witnessPass (fun index => bytes index ω) start).answers =
        .second round.val firstWord firstValues (.witness trial word []) := by rw [hAnswers]; exact hStart
  have hErase := eraseKey_loggedAt
    (runStateAt witnessPass (fun index => bytes index ω) start).answers
  rw [hLogged] at hErase
  apply second_witness_firstHit bytes ω start round firstWord trial word 0
  simpa only [eraseKey, erase, List.length_nil] using hErase.symm

theorem second_phase_first_factor_firstHit {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (ω : Ω) (steps : Nat) (round : RoundIndex)
    (firstWord : Nat) (prime : PrimePhase)
    (hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .second round.val firstWord prime) :
    ω ∈ FirstHitOn bytes round ⟨0, by decide⟩ {coreOfWord firstWord} Set.univ := by
  let answers := (runStateAt witnessPass (fun index => bytes index ω) steps).answers
  have hErase := eraseKey_loggedAt answers
  rw [hPhase] at hErase
  have hGood := goodKey_loggedAt answers
  have hOrigin := originKey_loggedAt answers
  cases hLogged : loggedKeyAt answers with
  | first r p => simp [eraseKey, hLogged] at hErase
  | second r word values p =>
      simp only [hLogged, eraseKey, KeyPhase.second.injEq] at hErase
      obtain ⟨hRound, hWord, _⟩ := hErase
      subst r
      subst word
      rw [hLogged] at hGood hOrigin
      exact first_origin_firstHit bytes ω steps round firstWord values hOrigin.1 hGood.1
  | recheckFirst r p pv q qv used => simp [eraseKey, hLogged] at hErase
  | recheckSecond r p pv q qv used => simp [eraseKey, hLogged] at hErase
  | found p pv q qv => simp [eraseKey, hLogged] at hErase
  | aborted => simp [eraseKey, hLogged] at hErase

theorem second_witness_pair_firstHits {Ω : Type*}
    (bytes : Nat → Ω → Fin 256) (ω : Ω) (steps : Nat) (round : RoundIndex)
    (firstWord trial word passed : Nat)
    (hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .second round.val firstWord (.witness trial word passed)) :
    ω ∈ FirstHitPairOn bytes round (coreOfWord firstWord) (coreOfWord word) Set.univ := by
  have hFirst := second_phase_first_factor_firstHit bytes ω steps round firstWord _ hPhase
  have hSecond := second_witness_firstHit bytes ω steps round firstWord trial word passed hPhase
  change ω ∈ FirstHitOn bytes round ⟨1, by decide⟩ {coreOfWord word}
    (FirstHitOn bytes round ⟨0, by decide⟩ {coreOfWord firstWord} Set.univ)
  rw [firstHitOn_current_inter]
  exact ⟨hSecond, hFirst⟩

theorem screened_prime_core_eligible (word : Nat)
    (hPrime : Nat.Prime (candidateWord word))
    (hScreen : candidateScreen (candidateWord word) = true) :
    coreOfWord word ∈ primeCores := by
  have hFive := candidateWord_at_least_five word
  have hGcd : Nat.gcd (candidateWord word - 1) 3 = 1 := by
    have h := hScreen
    simp only [candidateScreen, Bool.and_eq_true_eq_eq_true_and_eq_true, decide_eq_true_eq] at h
    exact h.1
  have hNotZero : candidateWord word % 3 ≠ 0 := by
    intro hZero
    have hDvd := Nat.dvd_of_mod_eq_zero hZero
    rcases (Nat.dvd_prime hPrime).mp hDvd with hOne | hEqual
    · norm_num at hOne
    · omega
  have hNotOne : candidateWord word % 3 ≠ 1 := by
    intro hOne
    have hMinus : (candidateWord word - 1) % 3 = 0 := by omega
    have hThree : Nat.gcd (candidateWord word - 1) 3 = 3 := by
      rw [Nat.gcd_comm, Nat.gcd_rec, hMinus]
      simp
    omega
  have hMod : candidateWord word % 3 = 2 := by
    have hRange := Nat.mod_lt (candidateWord word) (by decide : 0 < 3)
    omega
  apply Finset.mem_filter.mpr
  refine ⟨Finset.mem_univ _, ?_⟩
  exact ⟨hPrime, hMod⟩

end Cryptopals.Rsa39SourceFirstHit
