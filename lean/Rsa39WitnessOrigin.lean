import Rsa39WitnessRun
import Rsa39AnswerPrefix

/-!
Historical provenance for the two witness lists retained by a reported RSA
key. The forward run theorem starts from a live witness phase; this module
proves that a reported list has such a source-controller starting prefix.
-/

namespace Cryptopals.Rsa39WitnessOrigin

open Cryptopals.Rsa39WitnessLog
open Cryptopals.Rsa39KeyWitnessLog
open Cryptopals.Rsa39KeyWitnessSlots
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource
open Cryptopals.Rsa39AnswerPrefix
open Cryptopals.Rsa39ObservedAbort
open Cryptopals.Rsa39AdaptiveCursorTrace
open Cryptopals.Rsa39PrimeController

def FirstLive (round trial word : Nat) (values : List Nat)
    (answers : List (Option Nat)) : Prop :=
  ∃ prior, answers = prior ++ [some word] ++ values.map some ∧
    loggedKeyAt (prior ++ [some word]) =
      .first round (.witness trial word [])

def FirstOrigin (round word : Nat) (values : List Nat)
    (answers : List (Option Nat)) : Prop :=
  ∃ trial prior later,
    answers = prior ++ [some word] ++ values.map some ++ later ∧
    loggedKeyAt (prior ++ [some word]) =
      .first round (.witness trial word [])

def SecondLive (round firstWord : Nat) (firstValues : List Nat)
    (trial word : Nat) (values : List Nat)
    (answers : List (Option Nat)) : Prop :=
  ∃ prior, answers = prior ++ [some word] ++ values.map some ∧
    loggedKeyAt (prior ++ [some word]) =
      .second round firstWord firstValues (.witness trial word [])

def SecondOrigin (round firstWord : Nat) (firstValues : List Nat)
    (word : Nat) (values : List Nat)
    (answers : List (Option Nat)) : Prop :=
  ∃ trial prior later,
    answers = prior ++ [some word] ++ values.map some ++ later ∧
    loggedKeyAt (prior ++ [some word]) =
      .second round firstWord firstValues (.witness trial word [])

theorem firstOrigin_append (round word : Nat) (values : List Nat)
    (answers : List (Option Nat)) (result : Option Nat)
    (hOrigin : FirstOrigin round word values answers) :
    FirstOrigin round word values (answers ++ [result]) := by
  obtain ⟨trial, prior, later, hAnswers, hStart⟩ := hOrigin
  exact ⟨trial, prior, later ++ [result], by
    simp [hAnswers, List.append_assoc], hStart⟩

theorem secondOrigin_append (round firstWord : Nat)
    (firstValues : List Nat) (word : Nat) (values : List Nat)
    (answers : List (Option Nat)) (result : Option Nat)
    (hOrigin : SecondOrigin round firstWord firstValues
      word values answers) :
    SecondOrigin round firstWord firstValues word values
      (answers ++ [result]) := by
  obtain ⟨trial, prior, later, hAnswers, hStart⟩ := hOrigin
  exact ⟨trial, prior, later ++ [result], by
    simp [hAnswers, List.append_assoc], hStart⟩

def FirstPrimeOrigin (round : Nat) :
    LoggedPrimePhase → List (Option Nat) → Prop
  | .witness trial word values, answers =>
      FirstLive round trial word values answers
  | .found word values, answers =>
      FirstOrigin round word values answers
  | _, _ => True

def SecondPrimeOrigin (round firstWord : Nat)
    (firstValues : List Nat) :
    LoggedPrimePhase → List (Option Nat) → Prop
  | .witness trial word values, answers =>
      SecondLive round firstWord firstValues trial word values answers
  | .found word values, answers =>
      SecondOrigin round firstWord firstValues word values answers
  | _, _ => True

def OriginKey : LoggedKeyPhase → List (Option Nat) → Prop
  | .first round prime, answers => FirstPrimeOrigin round prime answers
  | .second round firstWord firstValues prime, answers =>
      FirstOrigin round firstWord firstValues answers ∧
        SecondPrimeOrigin round firstWord firstValues prime answers
  | .recheckFirst round firstWord firstValues secondWord secondValues _,
      answers =>
      FirstOrigin round firstWord firstValues answers ∧
        SecondOrigin round firstWord firstValues secondWord secondValues
          answers
  | .recheckSecond round firstWord firstValues secondWord secondValues _,
      answers =>
      FirstOrigin round firstWord firstValues answers ∧
        SecondOrigin round firstWord firstValues secondWord secondValues
          answers
  | .found firstWord firstValues secondWord secondValues, answers =>
      ∃ round,
        FirstOrigin round firstWord firstValues answers ∧
        SecondOrigin round firstWord firstValues secondWord secondValues
          answers
  | .aborted, _ => True

theorem firstPrime_origin_step (round : Nat)
    (prime : LoggedPrimePhase) (answers : List (Option Nat))
    (result : Option Nat)
    (hAt : loggedKeyAt answers = .first round prime)
    (hOrigin : FirstPrimeOrigin round prime answers) :
    FirstPrimeOrigin round (loggedStep prime result)
      (answers ++ [result]) := by
  cases prime with
  | candidate trial =>
      cases result with
      | none => simp [loggedStep, FirstPrimeOrigin]
      | some word =>
          by_cases hScreen : candidateScreen (candidateWord word) = true
          · have hStart : loggedKeyAt (answers ++ [some word]) =
                .first round (.witness trial word []) := by
              rw [loggedKeyAt_append_one, hAt]
              simp [loggedKeyStep, loggedStep, hScreen]
            have hLive : FirstLive round trial word []
                (answers ++ [some word]) :=
              ⟨answers, by simp, hStart⟩
            simpa [loggedStep, FirstPrimeOrigin, hScreen] using hLive
          · have hFalse : candidateScreen (candidateWord word) = false :=
              Bool.eq_false_iff.mpr hScreen
            simp [loggedStep, FirstPrimeOrigin, hFalse]
  | witness trial word values =>
      obtain ⟨prior, hAnswers, hStart⟩ := hOrigin
      cases result with
      | none => simp [loggedStep, FirstPrimeOrigin]
      | some value =>
          by_cases hPass : witnessPass (candidateWord word)
              (2 + value) = true
          · have hNext : answers ++ [some value] =
                prior ++ [some word] ++ (values ++ [value]).map some := by
              simp [hAnswers, List.map_append, List.append_assoc]
            by_cases hLast : values.length = 79
            · have hFinished : FirstOrigin round word
                  (values ++ [value]) (answers ++ [some value]) :=
                ⟨trial, prior, [], by simpa using hNext, hStart⟩
              simpa [loggedStep, FirstPrimeOrigin, hPass, hLast]
                using hFinished
            · have hLive : FirstLive round trial word
                  (values ++ [value]) (answers ++ [some value]) :=
                ⟨prior, hNext, hStart⟩
              simpa [loggedStep, FirstPrimeOrigin, hPass, hLast]
                using hLive
          · have hFalse : witnessPass (candidateWord word)
                (2 + value) = false := Bool.eq_false_iff.mpr hPass
            simp [loggedStep, FirstPrimeOrigin, hFalse]
  | found word values =>
      simpa [loggedStep, FirstPrimeOrigin] using
        firstOrigin_append round word values answers result hOrigin
  | aborted => simp [loggedStep, FirstPrimeOrigin]

theorem secondPrime_origin_step (round firstWord : Nat)
    (firstValues : List Nat) (prime : LoggedPrimePhase)
    (answers : List (Option Nat)) (result : Option Nat)
    (hAt : loggedKeyAt answers =
      .second round firstWord firstValues prime)
    (hOrigin : SecondPrimeOrigin round firstWord firstValues
      prime answers) :
    SecondPrimeOrigin round firstWord firstValues
      (loggedStep prime result) (answers ++ [result]) := by
  cases prime with
  | candidate trial =>
      cases result with
      | none => simp [loggedStep, SecondPrimeOrigin]
      | some word =>
          by_cases hScreen : candidateScreen (candidateWord word) = true
          · have hStart : loggedKeyAt (answers ++ [some word]) =
                .second round firstWord firstValues
                  (.witness trial word []) := by
              rw [loggedKeyAt_append_one, hAt]
              simp [loggedKeyStep, loggedStep, hScreen]
            have hLive : SecondLive round firstWord firstValues
                trial word [] (answers ++ [some word]) :=
              ⟨answers, by simp, hStart⟩
            simpa [loggedStep, SecondPrimeOrigin, hScreen] using hLive
          · have hFalse : candidateScreen (candidateWord word) = false :=
              Bool.eq_false_iff.mpr hScreen
            simp [loggedStep, SecondPrimeOrigin, hFalse]
  | witness trial word values =>
      obtain ⟨prior, hAnswers, hStart⟩ := hOrigin
      cases result with
      | none => simp [loggedStep, SecondPrimeOrigin]
      | some value =>
          by_cases hPass : witnessPass (candidateWord word)
              (2 + value) = true
          · have hNext : answers ++ [some value] =
                prior ++ [some word] ++ (values ++ [value]).map some := by
              simp [hAnswers, List.map_append, List.append_assoc]
            by_cases hLast : values.length = 79
            · have hFinished : SecondOrigin round firstWord firstValues
                  word (values ++ [value]) (answers ++ [some value]) :=
                ⟨trial, prior, [], by simpa using hNext, hStart⟩
              simpa [loggedStep, SecondPrimeOrigin, hPass, hLast]
                using hFinished
            · have hLive : SecondLive round firstWord firstValues
                  trial word (values ++ [value])
                  (answers ++ [some value]) :=
                ⟨prior, hNext, hStart⟩
              simpa [loggedStep, SecondPrimeOrigin, hPass, hLast]
                using hLive
          · have hFalse : witnessPass (candidateWord word)
                (2 + value) = false := Bool.eq_false_iff.mpr hPass
            simp [loggedStep, SecondPrimeOrigin, hFalse]
  | found word values =>
      simpa [loggedStep, SecondPrimeOrigin] using
        secondOrigin_append round firstWord firstValues word
          values answers result hOrigin
  | aborted => simp [loggedStep, SecondPrimeOrigin]

theorem originKey_step (phase : LoggedKeyPhase)
    (answers : List (Option Nat)) (result : Option Nat)
    (hAt : loggedKeyAt answers = phase)
    (hOrigin : OriginKey phase answers) :
    OriginKey (loggedKeyStep phase result) (answers ++ [result]) := by
  cases phase with
  | first round prime =>
      have hNext := firstPrime_origin_step round prime answers result
        hAt hOrigin
      cases hLogged : loggedStep prime result with
      | candidate trial =>
          simpa [loggedKeyStep, OriginKey, hLogged] using hNext
      | witness trial word values =>
          simpa [loggedKeyStep, OriginKey, hLogged] using hNext
      | found word values =>
          rw [hLogged] at hNext
          have hFinished : FirstOrigin round word values
              (answers ++ [result]) := by
            simpa [FirstPrimeOrigin] using hNext
          simpa [loggedKeyStep, OriginKey, hLogged,
            SecondPrimeOrigin] using (And.intro hFinished True.intro)
      | aborted => simp [loggedKeyStep, OriginKey, hLogged]
  | second round firstWord firstValues prime =>
      obtain ⟨hFirst, hSecond⟩ := hOrigin
      have hFirst' := firstOrigin_append round firstWord firstValues
        answers result hFirst
      have hNext := secondPrime_origin_step round firstWord firstValues
        prime answers result hAt hSecond
      cases hLogged : loggedStep prime result with
      | candidate trial =>
          simpa [loggedKeyStep, OriginKey, hLogged] using
            (And.intro hFirst' hNext)
      | witness trial word values =>
          simpa [loggedKeyStep, OriginKey, hLogged] using
            (And.intro hFirst' hNext)
      | found word values =>
          rw [hLogged] at hNext
          have hFinished : SecondOrigin round firstWord firstValues
              word values (answers ++ [result]) := by
            simpa [SecondPrimeOrigin] using hNext
          by_cases hPair : pairReady firstWord word = true
          · simpa [loggedKeyStep, OriginKey, hLogged, hPair] using
              (And.intro hFirst' hFinished)
          · have hFalse : pairReady firstWord word = false :=
              Bool.eq_false_iff.mpr hPair
            simp [loggedKeyStep, OriginKey, hLogged, hFalse,
              FirstPrimeOrigin]
      | aborted => simp [loggedKeyStep, OriginKey, hLogged]
  | recheckFirst round firstWord firstValues secondWord secondValues used =>
      obtain ⟨hFirst, hSecond⟩ := hOrigin
      have hBoth : FirstOrigin round firstWord firstValues
          (answers ++ [result]) ∧
          SecondOrigin round firstWord firstValues secondWord
            secondValues (answers ++ [result]) :=
        ⟨firstOrigin_append _ _ _ _ _ hFirst,
          secondOrigin_append _ _ _ _ _ _ _ hSecond⟩
      cases result with
      | none => simp [loggedKeyStep, OriginKey]
      | some value =>
          simp only [loggedKeyStep]
          split_ifs <;> simp [OriginKey] at * <;> exact hBoth
  | recheckSecond round firstWord firstValues secondWord secondValues used =>
      obtain ⟨hFirst, hSecond⟩ := hOrigin
      have hBoth : FirstOrigin round firstWord firstValues
          (answers ++ [result]) ∧
          SecondOrigin round firstWord firstValues secondWord
            secondValues (answers ++ [result]) :=
        ⟨firstOrigin_append _ _ _ _ _ hFirst,
          secondOrigin_append _ _ _ _ _ _ _ hSecond⟩
      cases result with
      | none => simp [loggedKeyStep, OriginKey]
      | some value =>
          simp only [loggedKeyStep]
          split_ifs <;> simp [OriginKey] at *
          · exact ⟨round, hBoth⟩
          · exact hBoth
  | found firstWord firstValues secondWord secondValues =>
      obtain ⟨round, hFirst, hSecond⟩ := hOrigin
      exact ⟨round,
        firstOrigin_append _ _ _ _ _ hFirst,
        secondOrigin_append _ _ _ _ _ _ _ hSecond⟩
  | aborted => simp [loggedKeyStep, OriginKey]

theorem originKey_loggedAt (answers : List (Option Nat)) :
    OriginKey (loggedKeyAt answers) answers := by
  have hFold : ∀ (phase : LoggedKeyPhase)
      (seen remaining : List (Option Nat)),
      loggedKeyAt seen = phase → OriginKey phase seen →
        OriginKey (remaining.foldl loggedKeyStep phase)
          (seen ++ remaining) := by
    intro phase seen remaining
    induction remaining generalizing phase seen with
    | nil =>
        intro _ hOrigin
        simpa using hOrigin
    | cons result tail ih =>
        intro hAt hOrigin
        have hNext := originKey_step phase seen result hAt hOrigin
        have hAtNext : loggedKeyAt (seen ++ [result]) =
            loggedKeyStep phase result := by
          rw [loggedKeyAt_append_one, hAt]
        have hTail := ih (loggedKeyStep phase result)
          (seen ++ [result]) hAtNext hNext
        simpa [List.append_assoc] using hTail
  change OriginKey
    ((answers.foldl loggedKeyStep) (.first 0 (.candidate 0)))
    ([] ++ answers)
  exact hFold (.first 0 (.candidate 0)) [] answers
    (by rfl) (by simp [OriginKey, FirstPrimeOrigin])

/-- Both witness runs of a reported key have an exact source-controller
starting prefix, not only an unlabelled occurrence in its answer list. -/
theorem found_key_has_two_origins
    (answers : List (Option Nat)) (firstWord secondWord : Nat)
    (hFound : keyPhaseAt witnessPass answers =
      .found firstWord secondWord) :
    ∃ round : Nat, ∃ firstValues secondValues : List Nat,
      FirstOrigin round firstWord firstValues answers ∧
      SecondOrigin round firstWord firstValues
        secondWord secondValues answers ∧
      CompleteWitnesses firstWord firstValues ∧
      CompleteWitnesses secondWord secondValues := by
  obtain ⟨firstValues, secondValues, hLogged, hFirst, hSecond⟩ :=
    found_key_has_two_eighty_witness_logs answers firstWord secondWord hFound
  have hOrigin := originKey_loggedAt answers
  rw [hLogged] at hOrigin
  obtain ⟨round, hFirstOrigin, hSecondOrigin⟩ := hOrigin
  exact ⟨round, firstValues, secondValues,
    hFirstOrigin, hSecondOrigin, hFirst, hSecond⟩

/-- A reported first factor's certified witness run has a real starting
source step, not merely a prefix of an abstract answer table. -/
theorem found_first_source_start
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps firstWord secondWord : Nat)
    (hFound : keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .found firstWord secondWord) :
    ∃ round trial start : Nat, ∃ firstValues : List Nat,
      start ≤ steps ∧
      loggedKeyAt
        (runStateAt witnessPass
          (fun index => bytes index ω) start).answers =
            .first round (.witness trial firstWord []) ∧
      CompleteWitnesses firstWord firstValues := by
  let answers :=
    (runStateAt witnessPass (fun index => bytes index ω) steps).answers
  obtain ⟨round, firstValues, _, hFirstOrigin, _, hComplete, _⟩ :=
    found_key_has_two_origins answers firstWord secondWord hFound
  obtain ⟨trial, prior, later, hAnswers, hStart⟩ := hFirstOrigin
  let pre : List (Option Nat) := prior ++ [some firstWord]
  have hLength : pre.length ≤ answers.length := by
    rw [hAnswers]
    simp [pre, List.length_append]
  obtain ⟨start, hStep, hPrefix⟩ :=
    stateAt_realizes_answer_prefix
      (chooseKey witnessPass) (fun index => bytes index ω)
      steps pre.length hLength
  have hTake : answers.take pre.length = pre := by
    rw [hAnswers]
    change (pre ++ firstValues.map some ++ later).take pre.length = pre
    rw [List.append_assoc]
    rw [List.take_append_of_le_length (Nat.le_refl _)]
    simp
  refine ⟨round, trial, start, firstValues, hStep, ?_, hComplete⟩
  have hSource :
      (runStateAt witnessPass
        (fun index => bytes index ω) start).answers = pre := by
    change (runStateAt witnessPass
      (fun index => bytes index ω) start).answers =
        answers.take pre.length at hPrefix
    rw [hTake] at hPrefix
    exact hPrefix
  rw [hSource]
  exact hStart

/-- The reported second factor's certified witness run likewise begins at
an actual source step of the same key-generation execution. -/
theorem found_second_source_start
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (steps firstWord secondWord : Nat)
    (hFound : keyPhaseAt witnessPass
      (runStateAt witnessPass (fun index => bytes index ω) steps).answers =
        .found firstWord secondWord) :
    ∃ round trial start : Nat, ∃ firstValues secondValues : List Nat,
      start ≤ steps ∧
      loggedKeyAt
        (runStateAt witnessPass
          (fun index => bytes index ω) start).answers =
            .second round firstWord firstValues
              (.witness trial secondWord []) ∧
      CompleteWitnesses firstWord firstValues ∧
      CompleteWitnesses secondWord secondValues := by
  let answers :=
    (runStateAt witnessPass (fun index => bytes index ω) steps).answers
  obtain ⟨round, firstValues, secondValues, _, hSecondOrigin,
    hFirstComplete, hSecondComplete⟩ :=
    found_key_has_two_origins answers firstWord secondWord hFound
  obtain ⟨trial, prior, later, hAnswers, hStart⟩ := hSecondOrigin
  let pre : List (Option Nat) := prior ++ [some secondWord]
  have hLength : pre.length ≤ answers.length := by
    rw [hAnswers]
    simp [pre, List.length_append]
  obtain ⟨start, hStep, hPrefix⟩ :=
    stateAt_realizes_answer_prefix
      (chooseKey witnessPass) (fun index => bytes index ω)
      steps pre.length hLength
  have hTake : answers.take pre.length = pre := by
    rw [hAnswers]
    change (pre ++ secondValues.map some ++ later).take pre.length = pre
    rw [List.append_assoc]
    rw [List.take_append_of_le_length (Nat.le_refl _)]
    simp
  refine ⟨round, trial, start, firstValues, secondValues,
    hStep, ?_, hFirstComplete, hSecondComplete⟩
  have hSource :
      (runStateAt witnessPass
        (fun index => bytes index ω) start).answers = pre := by
    change (runStateAt witnessPass
      (fun index => bytes index ω) start).answers =
        answers.take pre.length at hPrefix
    rw [hTake] at hPrefix
    exact hPrefix
  rw [hSource]
  exact hStart

/-- If a live first-prime witness has a later sampler answer in this same
source execution, its pair round and candidate trial must be in range. -/
theorem first_live_bounds_of_future_answer
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (earlier final round trial word : Nat) (values : List Nat)
    (result : Option Nat) (suffix : List (Option Nat))
    (hLogged : loggedKeyAt
      (runStateAt witnessPass
        (fun index => bytes index ω) earlier).answers =
          .first round (.witness trial word values))
    (hOrder : earlier ≤ final)
    (hFuture : (runStateAt witnessPass
      (fun index => bytes index ω) final).answers =
        (runStateAt witnessPass
          (fun index => bytes index ω) earlier).answers ++
          [result] ++ suffix) :
    round < 256 ∧ trial < 2^17 := by
  have hActive := stateAt_active_of_future_answer
    (chooseKey witnessPass) (fun index => bytes index ω)
    sourceStart earlier final result suffix hOrder hFuture
  obtain ⟨spec, hChoose⟩ := hActive
  change chooseKey witnessPass
    (runStateAt witnessPass
      (fun index => bytes index ω) earlier) = some spec at hChoose
  have hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) earlier).answers =
          .first round (.witness trial word values.length) := by
    have hErase := eraseKey_loggedAt
      (runStateAt witnessPass
        (fun index => bytes index ω) earlier).answers
    rw [hLogged] at hErase
    exact hErase.symm
  by_cases hRound : round < 256
  · by_cases hTrial : trial < 2^17
    · exact ⟨hRound, hTrial⟩
    · have hTrial' : ¬trial < 131072 := by
        simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
      simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
        primeCallOfPhase, hRound, hTrial'] at hChoose
  · simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
      hRound] at hChoose

theorem second_live_bounds_of_future_answer
    {Ω : Type*} (bytes : Nat → Ω → Fin 256) (ω : Ω)
    (earlier final round firstWord trial word : Nat)
    (firstValues values : List Nat)
    (result : Option Nat) (suffix : List (Option Nat))
    (hLogged : loggedKeyAt
      (runStateAt witnessPass
        (fun index => bytes index ω) earlier).answers =
          .second round firstWord firstValues
            (.witness trial word values))
    (hOrder : earlier ≤ final)
    (hFuture : (runStateAt witnessPass
      (fun index => bytes index ω) final).answers =
        (runStateAt witnessPass
          (fun index => bytes index ω) earlier).answers ++
          [result] ++ suffix) :
    round < 256 ∧ trial < 2^17 := by
  have hActive := stateAt_active_of_future_answer
    (chooseKey witnessPass) (fun index => bytes index ω)
    sourceStart earlier final result suffix hOrder hFuture
  obtain ⟨spec, hChoose⟩ := hActive
  change chooseKey witnessPass
    (runStateAt witnessPass
      (fun index => bytes index ω) earlier) = some spec at hChoose
  have hPhase : keyPhaseAt witnessPass
      (runStateAt witnessPass
        (fun index => bytes index ω) earlier).answers =
          .second round firstWord (.witness trial word values.length) := by
    have hErase := eraseKey_loggedAt
      (runStateAt witnessPass
        (fun index => bytes index ω) earlier).answers
    rw [hLogged] at hErase
    exact hErase.symm
  by_cases hRound : round < 256
  · by_cases hTrial : trial < 2^17
    · exact ⟨hRound, hTrial⟩
    · have hTrial' : ¬trial < 131072 := by
        simpa only [show (2 : Nat)^17 = 131072 by decide] using hTrial
      simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
        primeCallOfPhase, hRound, hTrial'] at hChoose
  · simp [chooseKey, tagKey, hPhase, callOfKeyPhase,
      hRound] at hChoose

end Cryptopals.Rsa39WitnessOrigin
