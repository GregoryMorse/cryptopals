import Rsa39WitnessLog
import Rsa39KeyController

/-!
A proof-only key-controller refinement retains the eighty passing witnesses
for both factors. Erasing the lists gives the exact source-shaped `KeyPhase`.
This is the deterministic certificate needed before bounding a wrong report
by the union of candidate witness-tail events.
-/

namespace Cryptopals.Rsa39KeyWitnessLog

open Cryptopals.Rsa39WitnessLog
open Cryptopals.Rsa39KeyController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39MillerRabinSource

inductive LoggedKeyPhase where
  | first (round : Nat) (prime : LoggedPrimePhase)
  | second (round firstWord : Nat) (firstValues : List Nat)
      (prime : LoggedPrimePhase)
  | recheckFirst (round firstWord : Nat) (firstValues : List Nat)
      (secondWord : Nat) (secondValues : List Nat) (used : Nat)
  | recheckSecond (round firstWord : Nat) (firstValues : List Nat)
      (secondWord : Nat) (secondValues : List Nat) (used : Nat)
  | found (firstWord : Nat) (firstValues : List Nat)
      (secondWord : Nat) (secondValues : List Nat)
  | aborted
deriving DecidableEq

def eraseKey : LoggedKeyPhase → KeyPhase
  | .first round prime => .first round (erase prime)
  | .second round firstWord _ prime =>
      .second round firstWord (erase prime)
  | .recheckFirst round firstWord _ secondWord _ used =>
      .recheckFirst round firstWord secondWord used
  | .recheckSecond round firstWord _ secondWord _ used =>
      .recheckSecond round firstWord secondWord used
  | .found firstWord _ secondWord _ => .found firstWord secondWord
  | .aborted => .aborted

def loggedKeyStep (phase : LoggedKeyPhase) (result : Option Nat) :
    LoggedKeyPhase :=
  match phase with
  | .first round prime =>
      match loggedStep prime result with
      | .found word values => .second round word values (.candidate 0)
      | .aborted => .aborted
      | next => .first round next
  | .second round firstWord firstValues prime =>
      match loggedStep prime result with
      | .found secondWord secondValues =>
          if pairReady firstWord secondWord then
            .recheckFirst round firstWord firstValues
              secondWord secondValues 0
          else .first (round + 1) (.candidate 0)
      | .aborted => .aborted
      | next => .second round firstWord firstValues next
  | .recheckFirst round firstWord firstValues
      secondWord secondValues used =>
      match result with
      | none => .aborted
      | some value =>
          if witnessPass (candidateWord firstWord) (2 + value) then
            if used + 1 = 80 then
              .recheckSecond round firstWord firstValues
                secondWord secondValues 0
            else .recheckFirst round firstWord firstValues
              secondWord secondValues (used + 1)
          else .aborted
  | .recheckSecond round firstWord firstValues
      secondWord secondValues used =>
      match result with
      | none => .aborted
      | some value =>
          if witnessPass (candidateWord secondWord) (2 + value) then
            if used + 1 = 80 then
              .found firstWord firstValues secondWord secondValues
            else .recheckSecond round firstWord firstValues
              secondWord secondValues (used + 1)
          else .aborted
  | .found firstWord firstValues secondWord secondValues =>
      .found firstWord firstValues secondWord secondValues
  | .aborted => .aborted

def loggedKeyAt (answers : List (Option Nat)) : LoggedKeyPhase :=
  answers.foldl loggedKeyStep (.first 0 (.candidate 0))

theorem eraseKey_step (phase : LoggedKeyPhase) (result : Option Nat) :
    eraseKey (loggedKeyStep phase result) =
      keyPhaseStep witnessPass (eraseKey phase) result := by
  cases phase with
  | first round prime =>
      simp only [eraseKey, keyPhaseStep]
      rw [← erase_step prime result]
      cases hNext : loggedStep prime result <;>
        simp [loggedKeyStep, erase, hNext]
  | second round firstWord firstValues prime =>
      simp only [eraseKey, keyPhaseStep]
      rw [← erase_step prime result]
      cases hNext : loggedStep prime result <;>
        simp [loggedKeyStep, erase, hNext]
      split_ifs <;> rfl
  | recheckFirst round firstWord firstValues secondWord secondValues used =>
      cases result with
      | none => rfl
      | some value =>
          simp [loggedKeyStep, eraseKey, keyPhaseStep]
          split_ifs <;> rfl
  | recheckSecond round firstWord firstValues secondWord secondValues used =>
      cases result with
      | none => rfl
      | some value =>
          simp [loggedKeyStep, eraseKey, keyPhaseStep]
          split_ifs <;> rfl
  | found firstWord firstValues secondWord secondValues => rfl
  | aborted => rfl

theorem eraseKey_fold (phase : LoggedKeyPhase)
    (answers : List (Option Nat)) :
    eraseKey (answers.foldl loggedKeyStep phase) =
      answers.foldl (keyPhaseStep witnessPass) (eraseKey phase) := by
  induction answers generalizing phase with
  | nil => rfl
  | cons result tail ih =>
      simp only [List.foldl_cons]
      rw [ih, eraseKey_step]

theorem eraseKey_loggedAt (answers : List (Option Nat)) :
    eraseKey (loggedKeyAt answers) =
      keyPhaseAt witnessPass answers := by
  exact eraseKey_fold (.first 0 (.candidate 0)) answers

def CompleteWitnesses (word : Nat) (values : List Nat) : Prop :=
  values.length = 80 ∧ allPass word values ∧
    candidateScreen (candidateWord word) = true

def GoodKey : LoggedKeyPhase → Prop
  | .first _ prime => GoodLog prime
  | .second _ firstWord firstValues prime =>
      CompleteWitnesses firstWord firstValues ∧ GoodLog prime
  | .recheckFirst _ firstWord firstValues secondWord secondValues _ =>
      CompleteWitnesses firstWord firstValues ∧
        CompleteWitnesses secondWord secondValues
  | .recheckSecond _ firstWord firstValues secondWord secondValues _ =>
      CompleteWitnesses firstWord firstValues ∧
        CompleteWitnesses secondWord secondValues
  | .found firstWord firstValues secondWord secondValues =>
      CompleteWitnesses firstWord firstValues ∧
        CompleteWitnesses secondWord secondValues
  | .aborted => True

theorem goodKey_step (phase : LoggedKeyPhase) (result : Option Nat)
    (hGood : GoodKey phase) :
    GoodKey (loggedKeyStep phase result) := by
  cases phase with
  | first round prime =>
      have hNext := good_step prime result hGood
      cases hLogged : loggedStep prime result with
      | candidate trial => simpa [loggedKeyStep, GoodKey, hLogged] using hNext
      | witness trial word values =>
          simpa [loggedKeyStep, GoodKey, hLogged] using hNext
      | found word values =>
          rw [hLogged] at hNext
          simpa [loggedKeyStep, GoodKey, CompleteWitnesses,
            GoodLog, hLogged] using hNext
      | aborted => simp [loggedKeyStep, GoodKey, hLogged]
  | second round firstWord firstValues prime =>
      obtain ⟨hFirst, hPrime⟩ := hGood
      have hNext := good_step prime result hPrime
      cases hLogged : loggedStep prime result with
      | candidate trial =>
          simpa [loggedKeyStep, GoodKey, hLogged] using
            (And.intro hFirst hNext)
      | witness trial word values =>
          simpa [loggedKeyStep, GoodKey, hLogged] using
            (And.intro hFirst hNext)
      | found word values =>
          rw [hLogged] at hNext
          by_cases hPair : pairReady firstWord word = true
          · simpa [loggedKeyStep, GoodKey, hLogged, hPair,
              CompleteWitnesses, GoodLog] using (And.intro hFirst hNext)
          · have hFalse : pairReady firstWord word = false :=
              Bool.eq_false_iff.mpr hPair
            simp [loggedKeyStep, GoodKey, hLogged, hFalse, GoodLog]
      | aborted => simp [loggedKeyStep, GoodKey, hLogged]
  | recheckFirst round firstWord firstValues secondWord secondValues used =>
      cases result with
      | none => simp [loggedKeyStep, GoodKey]
      | some value =>
          simp only [loggedKeyStep]
          split_ifs <;> simp [GoodKey] at * <;> exact hGood
  | recheckSecond round firstWord firstValues secondWord secondValues used =>
      cases result with
      | none => simp [loggedKeyStep, GoodKey]
      | some value =>
          simp only [loggedKeyStep]
          split_ifs <;> simp [GoodKey] at * <;> exact hGood
  | found firstWord firstValues secondWord secondValues =>
      simpa [loggedKeyStep] using hGood
  | aborted => simp [loggedKeyStep, GoodKey]

theorem goodKey_loggedAt (answers : List (Option Nat)) :
    GoodKey (loggedKeyAt answers) := by
  unfold loggedKeyAt
  have hFold : ∀ (phase : LoggedKeyPhase)
      (remaining : List (Option Nat)), GoodKey phase →
        GoodKey (remaining.foldl loggedKeyStep phase) := by
    intro phase remaining
    induction remaining generalizing phase with
    | nil => simp
    | cons result tail ih =>
        intro hGood
        simp only [List.foldl_cons]
        exact ih _ (goodKey_step phase result hGood)
  exact hFold (.first 0 (.candidate 0)) answers
    (by simp [GoodKey, GoodLog])

/-- Any completed source key-generation trace retains two exact 80-witness
passing certificates, one for each reported factor. -/
theorem found_key_has_two_eighty_witness_logs
    (answers : List (Option Nat)) (firstWord secondWord : Nat)
    (hFound : keyPhaseAt witnessPass answers =
      .found firstWord secondWord) :
    ∃ firstValues secondValues : List Nat,
      loggedKeyAt answers =
        .found firstWord firstValues secondWord secondValues ∧
      CompleteWitnesses firstWord firstValues ∧
      CompleteWitnesses secondWord secondValues := by
  have hErase := eraseKey_loggedAt answers
  rw [hFound] at hErase
  have hGood := goodKey_loggedAt answers
  cases hLogged : loggedKeyAt answers with
  | first round prime => simp [eraseKey, hLogged] at hErase
  | second round firstWord' firstValues prime =>
      simp [eraseKey, hLogged] at hErase
  | recheckFirst round firstWord' firstValues secondWord' secondValues used =>
      simp [eraseKey, hLogged] at hErase
  | recheckSecond round firstWord' firstValues secondWord' secondValues used =>
      simp [eraseKey, hLogged] at hErase
  | found firstWord' firstValues secondWord' secondValues =>
      have hWords : firstWord' = firstWord ∧ secondWord' = secondWord := by
        simpa [eraseKey, hLogged] using hErase
      rcases hWords with ⟨rfl, rfl⟩
      refine ⟨firstValues, secondValues, rfl, ?_⟩
      simpa [GoodKey, hLogged] using hGood
  | aborted => simp [eraseKey, hLogged] at hErase

/-- A completed candidate's witness run occupies a contiguous part of the
whole key-generation sampler-answer sequence. -/
def Segment (word : Nat) (values : List Nat)
    (answers : List (Option Nat)) : Prop :=
  ∃ prior later, answers = prior ++ [some word] ++ values.map some ++ later

theorem segment_append (word : Nat) (values : List Nat)
    (answers : List (Option Nat)) (result : Option Nat)
    (hSegment : Segment word values answers) :
    Segment word values (answers ++ [result]) := by
  obtain ⟨prior, later, hAnswers⟩ := hSegment
  exact ⟨prior, later ++ [result], by
    simp [hAnswers, List.append_assoc]⟩

def TraceKey : LoggedKeyPhase → List (Option Nat) → Prop
  | .first _ prime, answers => TraceLog prime answers
  | .second _ firstWord firstValues prime, answers =>
      Segment firstWord firstValues answers ∧ TraceLog prime answers
  | .recheckFirst _ firstWord firstValues secondWord secondValues _, answers =>
      Segment firstWord firstValues answers ∧
        Segment secondWord secondValues answers
  | .recheckSecond _ firstWord firstValues secondWord secondValues _, answers =>
      Segment firstWord firstValues answers ∧
        Segment secondWord secondValues answers
  | .found firstWord firstValues secondWord secondValues, answers =>
      Segment firstWord firstValues answers ∧
        Segment secondWord secondValues answers
  | .aborted, _ => True

theorem traceKey_step (phase : LoggedKeyPhase)
    (answers : List (Option Nat)) (result : Option Nat)
    (hTrace : TraceKey phase answers) :
    TraceKey (loggedKeyStep phase result) (answers ++ [result]) := by
  cases phase with
  | first round prime =>
      have hNext := trace_step prime answers result hTrace
      cases hLogged : loggedStep prime result with
      | candidate trial =>
          simpa [loggedKeyStep, TraceKey, hLogged] using hNext
      | witness trial word values =>
          simpa [loggedKeyStep, TraceKey, hLogged] using hNext
      | found word values =>
          rw [hLogged] at hNext
          have hSegment : Segment word values (answers ++ [result]) := by
            simpa [Segment, TraceLog] using hNext
          simpa [loggedKeyStep, TraceKey, hLogged, TraceLog] using
            (And.intro hSegment True.intro)
      | aborted => simp [loggedKeyStep, TraceKey, hLogged]
  | second round firstWord firstValues prime =>
      obtain ⟨hFirst, hPrime⟩ := hTrace
      have hFirst' := segment_append firstWord firstValues
        answers result hFirst
      have hNext := trace_step prime answers result hPrime
      cases hLogged : loggedStep prime result with
      | candidate trial =>
          simpa [loggedKeyStep, TraceKey, hLogged] using
            (And.intro hFirst' hNext)
      | witness trial word values =>
          simpa [loggedKeyStep, TraceKey, hLogged] using
            (And.intro hFirst' hNext)
      | found word values =>
          rw [hLogged] at hNext
          have hSecond : Segment word values (answers ++ [result]) := by
            simpa [Segment, TraceLog] using hNext
          by_cases hPair : pairReady firstWord word = true
          · simpa [loggedKeyStep, TraceKey, hLogged, hPair] using
              (And.intro hFirst' hSecond)
          · have hFalse : pairReady firstWord word = false :=
              Bool.eq_false_iff.mpr hPair
            simp [loggedKeyStep, TraceKey, hLogged, hFalse, TraceLog]
      | aborted => simp [loggedKeyStep, TraceKey, hLogged]
  | recheckFirst round firstWord firstValues secondWord secondValues used =>
      obtain ⟨hFirst, hSecond⟩ := hTrace
      have hBoth : Segment firstWord firstValues (answers ++ [result]) ∧
          Segment secondWord secondValues (answers ++ [result]) :=
        ⟨segment_append _ _ _ _ hFirst,
          segment_append _ _ _ _ hSecond⟩
      cases result with
      | none => simp [loggedKeyStep, TraceKey]
      | some value =>
          simp only [loggedKeyStep]
          split_ifs <;> simp [TraceKey] at * <;> exact hBoth
  | recheckSecond round firstWord firstValues secondWord secondValues used =>
      obtain ⟨hFirst, hSecond⟩ := hTrace
      have hBoth : Segment firstWord firstValues (answers ++ [result]) ∧
          Segment secondWord secondValues (answers ++ [result]) :=
        ⟨segment_append _ _ _ _ hFirst,
          segment_append _ _ _ _ hSecond⟩
      cases result with
      | none => simp [loggedKeyStep, TraceKey]
      | some value =>
          simp only [loggedKeyStep]
          split_ifs <;> simp [TraceKey] at * <;> exact hBoth
  | found firstWord firstValues secondWord secondValues =>
      obtain ⟨hFirst, hSecond⟩ := hTrace
      exact ⟨segment_append _ _ _ _ hFirst,
        segment_append _ _ _ _ hSecond⟩
  | aborted => simp [loggedKeyStep, TraceKey]

theorem traceKey_loggedAt (answers : List (Option Nat)) :
    TraceKey (loggedKeyAt answers) answers := by
  unfold loggedKeyAt
  have hFold : ∀ (phase : LoggedKeyPhase)
      (seen remaining : List (Option Nat)), TraceKey phase seen →
        TraceKey (remaining.foldl loggedKeyStep phase)
          (seen ++ remaining) := by
    intro phase seen remaining
    induction remaining generalizing phase seen with
    | nil => simp
    | cons result tail ih =>
        intro hTrace
        have hNext := traceKey_step phase seen result hTrace
        have hTail := ih (loggedKeyStep phase result)
          (seen ++ [result]) hNext
        simpa [List.append_assoc] using hTail
  change TraceKey
    ((answers.foldl loggedKeyStep) (.first 0 (.candidate 0)))
    ([] ++ answers)
  exact hFold (.first 0 (.candidate 0)) [] answers
    (by simp [TraceKey, TraceLog])

/-- A reported key has two actual 80-result passing segments in the source
answer list, one for each reported factor. -/
theorem found_key_has_two_source_answer_segments
    (answers : List (Option Nat)) (firstWord secondWord : Nat)
    (hFound : keyPhaseAt witnessPass answers =
      .found firstWord secondWord) :
    ∃ firstValues secondValues : List Nat,
      Segment firstWord firstValues answers ∧
      Segment secondWord secondValues answers ∧
      CompleteWitnesses firstWord firstValues ∧
      CompleteWitnesses secondWord secondValues := by
  obtain ⟨firstValues, secondValues, hLogged, hFirst, hSecond⟩ :=
    found_key_has_two_eighty_witness_logs answers firstWord secondWord hFound
  have hTrace := traceKey_loggedAt answers
  rw [hLogged] at hTrace
  exact ⟨firstValues, secondValues, hTrace.1, hTrace.2,
    hFirst, hSecond⟩

end Cryptopals.Rsa39KeyWitnessLog
