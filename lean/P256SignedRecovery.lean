import P256SignedCandidateScan
import P256SignedCompatibility

set_option autoImplicit false

/-! A bounded signed-word controller. It remembers the complete learned
digit sequence, tests all surviving one-digit completions against the full
public value, and advances only a uniquely resolved next digit. No scalar-
space enumeration, proposed recovered key or successful scan is supplied. -/
namespace Cryptopals.P256SignedRecovery

open P256SignedCandidateScan P256SignedCompatibility
open P256SignedSequence (evaluate Bounded)

structure PublicResult where
  key : Option Nat
  tests : Nat

def findPublic (check : Nat → Bool) (accumulator : Int) : List Int → PublicResult
  | [] => ⟨none, 0⟩
  | digit :: rest =>
      let candidate := (extend accumulator digit).toNat
      if check candidate then ⟨some candidate, 1⟩ else
        let later := findPublic check accumulator rest
        ⟨later.key, later.tests + 1⟩

inductive Decision (S : Type*) where
  | stop (key : Option Nat)
  | proceed (state : S) (known : List Int) (accumulator : Int)

structure StepResult (S : Type*) where
  decision : Decision S
  attempts : Nat
  oracleQueries : Nat
  publicTests : Nat

structure Report where
  key : Option Nat
  stages : Nat
  attempts : Nat
  oracleQueries : Nat
  publicTests : Nat

def stageCandidates (order : Nat) (known : List Int) (accumulator : Int) : List Int :=
  (admissible order accumulator).filter (fun digit => compatible (known ++ [digit]))

def stageScan {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S)
    (state : S) (known : List Int) (accumulator : Int) : ScanResult S :=
  scan (fun current => source current known) budget state (stageCandidates order known accumulator)

def step {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (known : List Int) (accumulator : Int) : StepResult S :=
  let tested := findPublic check accumulator (stageCandidates order known accumulator)
  match tested.key with
    | some key => ⟨Decision.stop (some key), 0, 0, tested.tests⟩
    | none =>
      let scanned := stageScan order budget source state known accumulator
      let decision := match scanned.candidates with
        | [digit] => Decision.proceed scanned.state (known ++ [digit]) (extend accumulator digit)
        | _ => Decision.stop none
      ⟨decision, scanned.observations.length,
        (scanned.observations.filter (fun observation => observation.available)).length, tested.tests⟩

def run {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool) :
    Nat → S → List Int → Int → Report
  | 0, _, _, _ => ⟨none, 0, 0, 0, 0⟩
  | fuel + 1, state, known, accumulator =>
      let current := step order budget source check state known accumulator
      match current.decision with
      | .stop key => ⟨key, 1, current.attempts, current.oracleQueries, current.publicTests⟩
      | .proceed nextState nextKnown nextValue =>
          let later := run order budget source check fuel nextState nextKnown nextValue
          ⟨later.key, later.stages + 1, later.attempts + current.attempts,
            later.oracleQueries + current.oracleQueries, later.publicTests + current.publicTests⟩

def recover {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool) (state : S) : Report :=
  if check 0 then ⟨some 0, 0, 0, 0, 1⟩ else
    let later := run order budget source check 52 state [] 0
    ⟨later.key, later.stages, later.attempts, later.oracleQueries, later.publicTests + 1⟩

theorem find_public_sound (check : Nat → Bool) (accumulator : Int)
    (candidates : List Int) (key : Nat) (found : (findPublic check accumulator candidates).key = some key) :
    check key = true := by
  induction candidates with
  | nil => simp [findPublic] at found
  | cons digit rest ih =>
      cases response : check (extend accumulator digit).toNat with
      | false => exact ih (by simpa only [findPublic, response, Bool.false_eq_true, ↓reduceIte] using found)
      | true =>
          have same : (extend accumulator digit).toNat = key := by simpa only [findPublic, response, ↓reduceIte, Option.some.injEq] using found
          simpa only [same] using response

theorem find_public_none_iff (check : Nat → Bool) (accumulator : Int) (candidates : List Int) :
    (findPublic check accumulator candidates).key = none ↔
      ∀ digit ∈ candidates, check (extend accumulator digit).toNat = false := by
  induction candidates with
  | nil => simp [findPublic]
  | cons digit rest ih =>
      cases response : check (extend accumulator digit).toNat <;> simp [findPublic, response, ih]

theorem find_public_test_bound (check : Nat → Bool) (accumulator : Int) (candidates : List Int) :
    (findPublic check accumulator candidates).tests ≤ candidates.length := by
  induction candidates with
  | nil => exact le_refl _
  | cons digit rest ih =>
      cases response : check (extend accumulator digit).toNat
      · simpa only [findPublic, response, Bool.false_eq_true, ↓reduceIte, List.length_cons] using Nat.succ_le_succ ih
      · simp [findPublic, response]

theorem find_public_exact (check : Nat → Bool) (accumulator : Int) (candidates : List Int)
    (secret : Nat) (sound : ∀ value, check value = true → value = secret)
    (digit : Int) (member : digit ∈ candidates) (target : (extend accumulator digit).toNat = secret)
    (accepts : check secret = true) : (findPublic check accumulator candidates).key = some secret := by
  cases found : (findPublic check accumulator candidates).key with
  | none =>
      have rejects := (find_public_none_iff check accumulator candidates).1 found digit member
      rw [target, accepts] at rejects
      cases rejects
  | some value =>
      have same := sound value (find_public_sound check accumulator candidates value found)
      simp only [same]

theorem step_success_iff {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (known : List Int) (accumulator : Int) (key : Nat) :
    (step order budget source check state known accumulator).decision = .stop (some key) ↔
      (findPublic check accumulator (stageCandidates order known accumulator)).key = some key := by
  dsimp only [step]
  split
  · rename_i value found
    simp only [Decision.stop.injEq, Option.some.injEq]
    simp only [found, Option.some.injEq]
  · rename_i absent
    split <;> simp_all

theorem step_proceeds {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (known : List Int) (accumulator digit : Int)
    (absent : (findPublic check accumulator (stageCandidates order known accumulator)).key = none)
    (singleton : (stageScan order budget source state known accumulator).candidates = [digit]) :
    (step order budget source check state known accumulator).decision =
      .proceed (stageScan order budget source state known accumulator).state
        (known ++ [digit]) (extend accumulator digit) := by
  dsimp only [step]
  rw [absent, singleton]

theorem stage_candidates_membership (order : Nat) (known : List Int) (accumulator digit : Int) :
    digit ∈ stageCandidates order known accumulator ↔
      digit ∈ admissible order accumulator ∧ compatible (known ++ [digit]) = true := by
  simp only [stageCandidates, List.mem_filter]

theorem stage_candidates_bound (order : Nat) (known : List Int) (accumulator : Int) :
    (stageCandidates order known accumulator).length ≤ 33 :=
  (List.length_filter_le _ _).trans (admissible_bound order accumulator)

theorem stage_candidates_nodup (order : Nat) (known : List Int) (accumulator : Int) :
    (stageCandidates order known accumulator).Nodup :=
  List.Nodup.filter _ (admissible_nodup order accumulator)

theorem step_proceed_shape {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (known : List Int) (accumulator : Int)
    (nextState : S) (nextKnown : List Int) (nextValue : Int)
    (advanced : (step order budget source check state known accumulator).decision =
      .proceed nextState nextKnown nextValue) :
    ∃ digit ∈ (stageScan order budget source state known accumulator).candidates,
      nextState = (stageScan order budget source state known accumulator).state ∧
      nextKnown = known ++ [digit] ∧ nextValue = extend accumulator digit := by
  dsimp only [step] at advanced
  split at advanced
  · simp at advanced
  · split at advanced
    · rename_i digit singleton
      simp only [Decision.proceed.injEq] at advanced
      refine ⟨digit, ?_, advanced.1.symm, advanced.2.1.symm, advanced.2.2.symm⟩
      rw [singleton]
      simp
    · simp at advanced

theorem step_proceed_length {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (known : List Int) (accumulator : Int)
    (nextState : S) (nextKnown : List Int) (nextValue : Int)
    (advanced : (step order budget source check state known accumulator).decision =
      .proceed nextState nextKnown nextValue) : nextKnown.length = known.length + 1 := by
  obtain ⟨digit, _, _, word, _⟩ := step_proceed_shape _ _ _ _ _ _ _ _ _ _ advanced
  simp only [word, List.length_append, List.length_singleton]

theorem step_proceed_value {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (known : List Int) (accumulator : Int)
    (nextState : S) (nextKnown : List Int) (nextValue : Int)
    (initial : evaluate 0 known = accumulator)
    (advanced : (step order budget source check state known accumulator).decision =
      .proceed nextState nextKnown nextValue) : evaluate 0 nextKnown = nextValue := by
  obtain ⟨digit, _, _, word, value⟩ := step_proceed_shape _ _ _ _ _ _ _ _ _ _ advanced
  rw [word, value, P256SignedSequence.evaluate_append, initial]
  rfl

theorem step_proceed_range_and_compatibility {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (known : List Int) (accumulator : Int)
    (nextState : S) (nextKnown : List Int) (nextValue : Int)
    (advanced : (step order budget source check state known accumulator).decision =
      .proceed nextState nextKnown nextValue) :
    0 ≤ nextValue ∧ nextValue < (order : Int) ∧ compatible nextKnown = true := by
  obtain ⟨digit, member, _, word, value⟩ := step_proceed_shape _ _ _ _ _ _ _ _ _ _ advanced
  have prior := ((scan_membership (fun current => source current known) budget state
    (stageCandidates order known accumulator) digit).1 member).1
  have permitted := (stage_candidates_membership order known accumulator digit).1 prior
  have within := (admissible_membership order accumulator digit).1 permitted.1
  exact ⟨value.symm ▸ within.2.1, value.symm ▸ within.2.2, word.symm ▸ permitted.2⟩

theorem step_attempt_bound {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (known : List Int) (accumulator : Int) :
    (step order budget source check state known accumulator).attempts ≤ budget := by
  dsimp only [step]
  split
  · exact Nat.zero_le _
  · exact scan_observation_bound _ _ _ _

theorem step_oracle_bound {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (known : List Int) (accumulator : Int) :
    (step order budget source check state known accumulator).oracleQueries ≤
      (step order budget source check state known accumulator).attempts := by
  dsimp only [step]
  split
  · exact le_refl _
  · exact List.length_filter_le _ _

theorem step_public_bound {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (known : List Int) (accumulator : Int) :
    (step order budget source check state known accumulator).publicTests ≤ 33 := by
  dsimp only [step]
  split <;> exact (find_public_test_bound _ _ _).trans (stage_candidates_bound _ _ _)

theorem public_readout_avoids_source {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (known : List Int) (accumulator : Int) (key : Nat)
    (found : (findPublic check accumulator (stageCandidates order known accumulator)).key = some key) :
    (step order budget source check state known accumulator).attempts = 0 ∧
      (step order budget source check state known accumulator).oracleQueries = 0 := by
  simp only [step, found, and_self]

theorem run_sound {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (fuel : Nat) (state : S) (known : List Int) (accumulator : Int) (key : Nat)
    (found : (run order budget source check fuel state known accumulator).key = some key) :
    check key = true := by
  induction fuel generalizing state known accumulator with
  | zero => simp [run] at found
  | succ fuel ih =>
      cases decision : (step order budget source check state known accumulator).decision with
      | stop result =>
          have same : result = some key := by simpa only [run, decision] using found
          have stopped : (step order budget source check state known accumulator).decision = .stop (some key) := by simpa only [same] using decision
          exact find_public_sound check accumulator _ key ((step_success_iff _ _ _ _ _ _ _ _).1 stopped)
      | proceed nextState nextKnown nextValue =>
          exact ih nextState nextKnown nextValue (by simpa only [run, decision] using found)

theorem recover_sound {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (key : Nat) (found : (recover order budget source check state).key = some key) :
    check key = true := by
  cases zero : check 0 with
  | false => exact run_sound _ _ _ _ _ _ _ _ key (by simpa only [recover, zero, Bool.false_eq_true, ↓reduceIte] using found)
  | true =>
      have same : 0 = key := by simpa only [recover, zero, ↓reduceIte, Option.some.injEq] using found
      simpa only [same] using zero

theorem run_work_bound {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (fuel : Nat) (state : S) (known : List Int) (accumulator : Int) :
    let report := run order budget source check fuel state known accumulator
    report.stages ≤ fuel ∧ report.attempts ≤ fuel * budget ∧
      report.oracleQueries ≤ report.attempts ∧ report.publicTests ≤ fuel * 33 := by
  induction fuel generalizing state known accumulator with
  | zero => simp [run]
  | succ fuel ih =>
      have attempts := step_attempt_bound order budget source check state known accumulator
      have queries := step_oracle_bound order budget source check state known accumulator
      have tests := step_public_bound order budget source check state known accumulator
      cases decision : (step order budget source check state known accumulator).decision with
      | stop key =>
          simp only [run, decision]
          constructor
          · omega
          constructor
          · nlinarith
          exact ⟨queries, by omega⟩
      | proceed nextState nextKnown nextValue =>
          have later := ih nextState nextKnown nextValue
          simp only [run, decision]
          dsimp only at later
          constructor
          · omega
          constructor
          · nlinarith
          exact ⟨by omega, by omega⟩

theorem recover_work_bound {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool) (state : S) :
    let report := recover order budget source check state
    report.stages ≤ 52 ∧ report.attempts ≤ 52 * budget ∧
      report.oracleQueries ≤ report.attempts ∧ report.publicTests ≤ 1717 := by
  cases zero : check 0 with
  | true => simp [recover, zero]
  | false =>
      have bound := run_work_bound order budget source check 52 state [] 0
      dsimp only at bound
      simp only [recover, zero, Bool.false_eq_true, ↓reduceIte]
      exact ⟨bound.1, bound.2.1, bound.2.2.1, by omega⟩

end Cryptopals.P256SignedRecovery
