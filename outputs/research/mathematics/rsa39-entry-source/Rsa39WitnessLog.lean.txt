import Rsa39MillerRabinHost

/-!
A proof-only witness log for the source prime-search controller. Erasing
the log reproduces `PrimePhase` exactly. A terminal found phase therefore
carries eighty actual passing source witness results, rather than merely an
unexplained counter value.
-/

namespace Cryptopals.Rsa39WitnessLog

open Cryptopals.Rsa39CandidateController
open Cryptopals.Rsa39PrimeController
open Cryptopals.Rsa39MillerRabinSource

inductive LoggedPrimePhase where
  | candidate (trial : Nat)
  | witness (trial word : Nat) (values : List Nat)
  | found (word : Nat) (values : List Nat)
  | aborted
deriving DecidableEq

def erase : LoggedPrimePhase → PrimePhase
  | .candidate trial => .candidate trial
  | .witness trial word values => .witness trial word values.length
  | .found word _ => .found word
  | .aborted => .aborted

def loggedStep
    (phase : LoggedPrimePhase) (result : Option Nat) : LoggedPrimePhase :=
  match phase with
  | .candidate trial =>
      match result with
      | none => .aborted
      | some word =>
          if candidateScreen (candidateWord word) then
            .witness trial word []
          else .candidate (trial + 1)
  | .witness trial word values =>
      match result with
      | none => .aborted
      | some value =>
          if witnessPass (candidateWord word) (2 + value) then
            let next := values ++ [value]
            if next.length = 80 then .found word next
            else .witness trial word next
          else .candidate (trial + 1)
  | .found word values => .found word values
  | .aborted => .aborted

def loggedAt (answers : List (Option Nat)) : LoggedPrimePhase :=
  answers.foldl loggedStep (.candidate 0)

theorem erase_step (phase : LoggedPrimePhase) (result : Option Nat) :
    erase (loggedStep phase result) =
      primePhaseStep witnessPass (erase phase) result := by
  cases phase with
  | candidate trial =>
      cases result with
      | none => rfl
      | some word =>
          simp [loggedStep, erase, primePhaseStep]
          split_ifs <;> rfl
  | witness trial word values =>
      cases result with
      | none => rfl
      | some value =>
          by_cases hPass : witnessPass (candidateWord word) (2 + value) = true
          · by_cases hLast : values.length = 79
            · simp [loggedStep, erase, primePhaseStep,
                witnessAccepted, hPass, hLast]
            · simp [loggedStep, erase, primePhaseStep,
                witnessAccepted, hPass, hLast]
          · have hFalse : witnessPass (candidateWord word)
                (2 + value) = false := Bool.eq_false_iff.mpr hPass
            simp [loggedStep, erase, primePhaseStep,
              witnessAccepted, hFalse]
  | found word values => rfl
  | aborted => rfl

theorem erase_fold
    (phase : LoggedPrimePhase) (answers : List (Option Nat)) :
    erase (answers.foldl loggedStep phase) =
      answers.foldl (primePhaseStep witnessPass) (erase phase) := by
  induction answers generalizing phase with
  | nil => rfl
  | cons answer tail ih =>
      simp only [List.foldl_cons]
      rw [ih, erase_step]

theorem erase_loggedAt (answers : List (Option Nat)) :
    erase (loggedAt answers) =
      primePhaseAt witnessPass answers := by
  exact erase_fold (.candidate 0) answers

def allPass (word : Nat) (values : List Nat) : Prop :=
  ∀ value ∈ values,
    witnessPass (candidateWord word) (2 + value) = true

def GoodLog : LoggedPrimePhase → Prop
  | .candidate _ => True
  | .witness _ word values =>
      values.length < 80 ∧ allPass word values ∧
        candidateScreen (candidateWord word) = true
  | .found word values =>
      values.length = 80 ∧ allPass word values ∧
        candidateScreen (candidateWord word) = true
  | .aborted => True

theorem allPass_append (word : Nat) (values : List Nat) (value : Nat)
    (hValues : allPass word values)
    (hValue : witnessPass (candidateWord word) (2 + value) = true) :
    allPass word (values ++ [value]) := by
  intro selected hMember
  rcases List.mem_append.mp hMember with hOld | hNew
  · exact hValues selected hOld
  · have hEq : selected = value := by simpa using hNew
    subst selected
    exact hValue

theorem good_step (phase : LoggedPrimePhase) (result : Option Nat)
    (hGood : GoodLog phase) :
    GoodLog (loggedStep phase result) := by
  cases phase with
  | candidate trial =>
      cases result with
      | none => simp [loggedStep, GoodLog]
      | some word =>
          simp [loggedStep, GoodLog, allPass]
          split_ifs <;> simp_all
  | witness trial word values =>
      obtain ⟨hLength, hValues, hScreen⟩ := hGood
      cases result with
      | none => simp [loggedStep, GoodLog]
      | some value =>
          by_cases hPass : witnessPass (candidateWord word)
              (2 + value) = true
          · have hNext := allPass_append word values value hValues hPass
            by_cases hLast : values.length = 79
            · have hFinal : (values ++ [value]).length = 80 := by
                simp [hLast]
              simp [loggedStep, hPass, GoodLog,
                hFinal, hNext, hScreen]
            · have hShort : (values ++ [value]).length < 80 := by
                simp only [List.length_append, List.length_singleton]
                omega
              have hShort' : values.length + 1 < 80 := by
                simpa using hShort
              simpa [loggedStep, hPass, hLast, GoodLog] using
                (show values.length + 1 < 80 ∧
                    allPass word (values ++ [value]) ∧
                    candidateScreen (candidateWord word) = true from
                  ⟨hShort', hNext, hScreen⟩)
          · have hFalse : witnessPass (candidateWord word)
                (2 + value) = false := Bool.eq_false_iff.mpr hPass
            simp [loggedStep, hFalse, GoodLog]
  | found word values => simpa [loggedStep] using hGood
  | aborted => simp [loggedStep, GoodLog]

theorem good_loggedAt (answers : List (Option Nat)) :
    GoodLog (loggedAt answers) := by
  unfold loggedAt
  have hFold : ∀ (phase : LoggedPrimePhase)
      (remaining : List (Option Nat)), GoodLog phase →
        GoodLog (remaining.foldl loggedStep phase) := by
    intro phase remaining
    induction remaining generalizing phase with
    | nil => simp
    | cons result tail ih =>
        intro hGood
        simp only [List.foldl_cons]
        exact ih _ (good_step phase result hGood)
  exact hFold (.candidate 0) answers (by simp [GoodLog])

/-- In a live witness phase, the current candidate word and its accepted
witnesses are the suffix of the actual sampler-answer list. After `.found`,
later irrelevant answers may form a suffix. -/
def TraceLog : LoggedPrimePhase → List (Option Nat) → Prop
  | .candidate _, _ => True
  | .witness _ word values, answers =>
      ∃ prior, answers = prior ++ [some word] ++ values.map some
  | .found word values, answers =>
      ∃ prior later,
        answers = prior ++ [some word] ++ values.map some ++ later
  | .aborted, _ => True

theorem trace_step
    (phase : LoggedPrimePhase) (answers : List (Option Nat))
    (result : Option Nat) (hTrace : TraceLog phase answers) :
    TraceLog (loggedStep phase result) (answers ++ [result]) := by
  cases phase with
  | candidate trial =>
      cases result with
      | none => simp [loggedStep, TraceLog]
      | some word =>
          by_cases hScreen : candidateScreen (candidateWord word) = true
          · simp [loggedStep, hScreen, TraceLog]
          · have hFalse : candidateScreen (candidateWord word) = false :=
              Bool.eq_false_iff.mpr hScreen
            simp [loggedStep, hFalse, TraceLog]
  | witness trial word values =>
      obtain ⟨prior, hAnswers⟩ := hTrace
      cases result with
      | none => simp [loggedStep, TraceLog]
      | some value =>
          by_cases hPass : witnessPass (candidateWord word) (2 + value) = true
          · have hNext :
                answers ++ [some value] =
                  prior ++ [some word] ++ (values ++ [value]).map some := by
                simp [hAnswers, List.map_append, List.append_assoc]
            by_cases hLast : values.length = 79
            · simp [loggedStep, hPass, hLast, TraceLog]
              exact ⟨prior, [], by simpa using hNext⟩
            · simp [loggedStep, hPass, hLast, TraceLog]
              exact ⟨prior, by simpa [List.map_append,
                List.append_assoc] using hNext⟩
          · have hFalse : witnessPass (candidateWord word)
                (2 + value) = false := Bool.eq_false_iff.mpr hPass
            simp [loggedStep, hFalse, TraceLog]
  | found word values =>
      obtain ⟨prior, later, hAnswers⟩ := hTrace
      simp [loggedStep, TraceLog]
      exact ⟨prior, later ++ [result], by
        simp [hAnswers, List.append_assoc]⟩
  | aborted => simp [loggedStep, TraceLog]

theorem trace_fold
    (phase : LoggedPrimePhase) (seen remaining : List (Option Nat))
    (hTrace : TraceLog phase seen) :
    TraceLog (remaining.foldl loggedStep phase)
      (seen ++ remaining) := by
  induction remaining generalizing phase seen with
  | nil => simpa using hTrace
  | cons result tail ih =>
      have hNext := trace_step phase seen result hTrace
      have hTail := ih (loggedStep phase result)
        (seen ++ [result]) hNext
      simpa [List.append_assoc] using hTail

theorem trace_loggedAt (answers : List (Option Nat)) :
    TraceLog (loggedAt answers) answers := by
  change TraceLog (answers.foldl loggedStep (.candidate 0)) ([] ++ answers)
  exact trace_fold (.candidate 0) [] answers (by simp [TraceLog])

/-- Any source prime search that reports a word has a concrete list of
eighty sampled bases; every one passed the source Miller--Rabin function. -/
theorem found_has_eighty_passing_witnesses
    (answers : List (Option Nat)) (word : Nat)
    (hFound : primePhaseAt witnessPass answers = .found word) :
    ∃ values : List Nat,
      (loggedAt answers) = .found word values ∧
      values.length = 80 ∧ allPass word values ∧
      candidateScreen (candidateWord word) = true := by
  have hErase := erase_loggedAt answers
  rw [hFound] at hErase
  have hGood := good_loggedAt answers
  cases hLogged : loggedAt answers with
  | candidate trial => simp [erase, hLogged] at hErase
  | witness trial witnessWord values => simp [erase, hLogged] at hErase
  | found foundWord values =>
      have hWord : foundWord = word := by
        simpa [erase, hLogged] using hErase
      subst foundWord
      refine ⟨values, rfl, ?_⟩
      have hCertified : values.length = 80 ∧ allPass word values ∧
          candidateScreen (candidateWord word) = true := by
        simpa [GoodLog, hLogged] using hGood
      exact hCertified
  | aborted => simp [erase, hLogged] at hErase

/-- Strong source certificate: the eighty passing witness results are a
contiguous segment immediately after the candidate word in the actual
sampler-answer list. -/
theorem found_has_eighty_source_answers
    (answers : List (Option Nat)) (word : Nat)
    (hFound : primePhaseAt witnessPass answers = .found word) :
    ∃ prior later : List (Option Nat), ∃ values : List Nat,
      answers = prior ++ [some word] ++ values.map some ++ later ∧
      values.length = 80 ∧ allPass word values ∧
      candidateScreen (candidateWord word) = true := by
  obtain ⟨values, hLogged, hLength, hPass, hScreen⟩ :=
    found_has_eighty_passing_witnesses answers word hFound
  have hTrace := trace_loggedAt answers
  rw [hLogged] at hTrace
  obtain ⟨prior, later, hAnswers⟩ := hTrace
  exact ⟨prior, later, values, hAnswers, hLength, hPass, hScreen⟩

end Cryptopals.Rsa39WitnessLog
