import P256SignedRecovery

set_option autoImplicit false

/-! Tail-recursive scan without retained observation history. The exact
reference records remain available to the proof but are not runtime fields.
All state, candidates, attempt/query counters and final reports are equal
to the established controller, including early stop and unavailable trials. -/
namespace Cryptopals.P256StreamingRecovery

open P256SignedCandidateScan
open P256SignedRecovery (stageCandidates findPublic Decision StepResult Report)

structure ScanResult (S : Type*) where
  state : S
  candidates : List Int
  attempts : Nat
  queries : Nat

def loop {S : Type*} (next : S → Observation × S) :
    Nat → S → List Int → Nat → Nat → ScanResult S
  | 0, state, candidates, attempts, queries => ⟨state, candidates, attempts, queries⟩
  | fuel + 1, state, candidates, attempts, queries =>
      if candidates.length ≤ 1 then ⟨state, candidates, attempts, queries⟩ else
      let current := next state
      loop next fuel current.2 (candidates.filter current.1.keeps)
        (attempts + 1) (queries + if current.1.available then 1 else 0)

theorem loop_exact {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) (attempts queries : Nat) :
    loop next fuel state candidates attempts queries =
      let reference := P256SignedCandidateScan.scan next fuel state candidates
      ⟨reference.state, reference.candidates, attempts + reference.observations.length,
        queries + (reference.observations.filter (fun observation => observation.available)).length⟩ := by
  induction fuel generalizing state candidates attempts queries with
  | zero => simp only [loop, P256SignedCandidateScan.scan, List.length_nil, List.filter_nil, Nat.add_zero]
  | succ fuel ih =>
      by_cases short : candidates.length ≤ 1
      · simp only [loop, P256SignedCandidateScan.scan, short, ↓reduceIte, List.length_nil, List.filter_nil, Nat.add_zero]
      · cases current : next state with
        | mk observation nextState =>
            cases available : observation.available <;>
              simp [loop, P256SignedCandidateScan.scan, short, current, ih, available,
                Nat.add_assoc, Nat.add_comm]

def scan {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) : ScanResult S :=
  loop next fuel state candidates 0 0

theorem scan_exact {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) :
    scan next fuel state candidates =
      let reference := P256SignedCandidateScan.scan next fuel state candidates
      ⟨reference.state, reference.candidates, reference.observations.length,
        (reference.observations.filter (fun observation => observation.available)).length⟩ := by
  simp only [scan, loop_exact, Nat.zero_add]

theorem scan_attempt_bound {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) :
    (scan next fuel state candidates).attempts ≤ fuel := by
  rw [scan_exact]
  exact scan_observation_bound next fuel state candidates

theorem scan_query_bound {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) :
    (scan next fuel state candidates).queries ≤ (scan next fuel state candidates).attempts := by
  rw [scan_exact]
  exact List.length_filter_le _ _

theorem scan_candidate_bound {S : Type*} (next : S → Observation × S)
    (fuel : Nat) (state : S) (candidates : List Int) :
    (scan next fuel state candidates).candidates.length ≤ candidates.length := by
  rw [scan_exact]
  exact P256SignedCandidateScan.scan_candidate_bound next fuel state candidates

def step {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (known : List Int) (accumulator : Int) : StepResult S :=
  let tested := findPublic check accumulator (stageCandidates order known accumulator)
  match tested.key with
  | some key => ⟨Decision.stop (some key), 0, 0, tested.tests⟩
  | none =>
      let scanned := scan (fun current => source current known) budget state (stageCandidates order known accumulator)
      let decision := match scanned.candidates with
        | [digit] => Decision.proceed scanned.state (known ++ [digit]) (extend accumulator digit)
        | _ => Decision.stop none
      ⟨decision, scanned.attempts, scanned.queries, tested.tests⟩

theorem step_exact {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (state : S) (known : List Int) (accumulator : Int) :
    step order budget source check state known accumulator =
      P256SignedRecovery.step order budget source check state known accumulator := by
  simp only [step, P256SignedRecovery.step, scan_exact, P256SignedRecovery.stageScan]
  rfl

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

theorem run_exact {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool)
    (fuel : Nat) (state : S) (known : List Int) (accumulator : Int) :
    run order budget source check fuel state known accumulator =
      P256SignedRecovery.run order budget source check fuel state known accumulator := by
  induction fuel generalizing state known accumulator with
  | zero => rfl
  | succ fuel ih =>
      simp only [run, P256SignedRecovery.run, step_exact]
      cases decision : (P256SignedRecovery.step order budget source check state known accumulator).decision <;> simp_all

def recover {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool) (state : S) : Report :=
  if check 0 then ⟨some 0, 0, 0, 0, 1⟩ else
    let later := run order budget source check 52 state [] 0
    ⟨later.key, later.stages, later.attempts, later.oracleQueries, later.publicTests + 1⟩

theorem recover_exact {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool) (state : S) :
    recover order budget source check state = P256SignedRecovery.recover order budget source check state := by
  simp only [recover, P256SignedRecovery.recover, run_exact]

theorem recover_work_bound {S : Type*} (order budget : Nat)
    (source : S → List Int → Observation × S) (check : Nat → Bool) (state : S) :
    let report := recover order budget source check state
    report.stages ≤ 52 ∧ report.attempts ≤ 52 * budget ∧
      report.oracleQueries ≤ report.attempts ∧ report.publicTests ≤ 1717 := by
  rw [recover_exact]
  exact P256SignedRecovery.recover_work_bound order budget source check state

end Cryptopals.P256StreamingRecovery
