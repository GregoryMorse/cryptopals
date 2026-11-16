import P256ProducerMeter
import P256StreamingRecovery
import P256ProducerStorage
import P256SignedReliabilityGroup

set_option autoImplicit false

/-! Whole-controller arithmetic pricing for the explicit one-proposal
source. The work follows actual branches and actual attempted calls, not
an assumed successful scan. Primitive prices name complete fixed-width
kernels, and external input/reply operations are priced separately. -/
namespace Cryptopals.P256ProducerRecoveryWork

open P256CarryFault P256CurveParameters P256ManualXObservation
open P256SignedCandidateScan P256SignedRecovery
open P256ProducerMeter (Prices attemptPrice)

abbrev Seeds := Nat → Fin limbModulus
abbrev Reply := Nat → Nat → P256PointAlgebra.Point Nat → Bool

theorem available_proposal_is_known_log (mode : Mode) (seeds : Seeds) (reply : Reply)
    (counter : Nat) (known : List Int)
    (available : (P256BoundedPattern.packet mode seeds reply counter known).available = true) :
    P256ScalarGroupPrimitives.Rep (coefficient : Field) (P256KnownLogProposal.rawPoint (seeds counter).val)
      (((seeds counter).val : Int) • generator) := by
  rw [P256BoundedPattern.packet_availability] at available
  exact P256KnownLogProposal.raw_point_represents (seeds counter).val
    ((P256KnownLogProposal.valid_seed_iff _).1 available).2

def scanWork (mode : Mode) (prices : Prices) (seeds : Seeds) (reply : Reply) (known : List Int) :
    Nat → Nat → List Int → Nat
  | 0, _, _ => 0
  | fuel + 1, state, candidates =>
      if candidates.length ≤ 1 then 0 else
      let current := P256BoundedPattern.source mode seeds reply state known
      P256ProducerMeter.work prices (P256ProducerMeter.packet mode seeds reply state known) +
        scanWork mode prices seeds reply known fuel current.2 (candidates.filter current.1.keeps)

theorem scan_work_le_actual_attempts (mode : Mode) (prices : Prices) (seeds : Seeds) (reply : Reply)
    (known : List Int) (fuel state : Nat) (candidates : List Int) :
    scanWork mode prices seeds reply known fuel state candidates ≤
      (P256SignedCandidateScan.scan (fun current => P256BoundedPattern.source mode seeds reply current known)
        fuel state candidates).observations.length * attemptPrice prices := by
  induction fuel generalizing state candidates with
  | zero => simp only [scanWork, scan, List.length_nil, Nat.zero_mul]; exact le_rfl
  | succ fuel ih =>
      by_cases short : candidates.length ≤ 1
      · simp only [scanWork, scan, short, ↓reduceIte, List.length_nil, Nat.zero_mul]; exact le_rfl
      · have current := P256ProducerMeter.one_attempt_work mode prices seeds reply state known
        have later := ih (P256BoundedPattern.source mode seeds reply state known).2
          (candidates.filter (P256BoundedPattern.source mode seeds reply state known).1.keeps)
        simp only [scanWork, scan, short, ↓reduceIte, List.length_cons]
        simpa only [Nat.add_mul, Nat.one_mul, Nat.add_comm] using Nat.add_le_add current later

def stepWork (mode : Mode) (prices : Prices) (seeds : Seeds) (reply : Reply)
    (order budget : Nat) (check : Nat → Bool) (state : Nat) (known : List Int) (accumulator : Int) : Nat :=
  match (findPublic check accumulator (stageCandidates order known accumulator)).key with
  | some _ => 0
  | none => scanWork mode prices seeds reply known budget state (stageCandidates order known accumulator)

theorem step_work_le_actual_attempts (mode : Mode) (prices : Prices) (seeds : Seeds) (reply : Reply)
    (order budget : Nat) (check : Nat → Bool) (state : Nat) (known : List Int) (accumulator : Int) :
    stepWork mode prices seeds reply order budget check state known accumulator ≤
      (step order budget (P256BoundedPattern.source mode seeds reply) check state known accumulator).attempts * attemptPrice prices := by
  cases found : (findPublic check accumulator (stageCandidates order known accumulator)).key with
  | none =>
      simpa only [stepWork, step, found, stageScan] using
        scan_work_le_actual_attempts mode prices seeds reply known budget state (stageCandidates order known accumulator)
  | some key => simp only [stepWork, step, found]; exact Nat.zero_le _

def runWork (mode : Mode) (prices : Prices) (seeds : Seeds) (reply : Reply)
    (order budget : Nat) (check : Nat → Bool) : Nat → Nat → List Int → Int → Nat
  | 0, _, _, _ => 0
  | fuel + 1, state, known, accumulator =>
      let current := step order budget (P256BoundedPattern.source mode seeds reply) check state known accumulator
      let here := stepWork mode prices seeds reply order budget check state known accumulator
      match current.decision with
      | .stop _ => here
      | .proceed nextState nextKnown nextValue =>
          here + runWork mode prices seeds reply order budget check fuel nextState nextKnown nextValue

theorem run_work_le_actual_attempts (mode : Mode) (prices : Prices) (seeds : Seeds) (reply : Reply)
    (order budget : Nat) (check : Nat → Bool) (fuel state : Nat) (known : List Int) (accumulator : Int) :
    runWork mode prices seeds reply order budget check fuel state known accumulator ≤
      (run order budget (P256BoundedPattern.source mode seeds reply) check fuel state known accumulator).attempts * attemptPrice prices := by
  induction fuel generalizing state known accumulator with
  | zero => exact Nat.zero_le _
  | succ fuel ih =>
      have here := step_work_le_actual_attempts mode prices seeds reply order budget check state known accumulator
      cases decision : (step order budget (P256BoundedPattern.source mode seeds reply) check state known accumulator).decision with
      | stop key => simpa only [runWork, run, decision] using here
      | proceed nextState nextKnown nextValue =>
        have later := ih nextState nextKnown nextValue
        simpa only [runWork, run, decision, Nat.add_mul, Nat.add_comm] using Nat.add_le_add here later

def publicCheck (point : curve.Point) : Nat → Bool :=
  P256SignedPublicCheck.manualTest (AffineCanonicalCoordinates.pointCoordinates prime point)

def recoverWork (mode : Mode) (prices : Prices) (seeds : Seeds) (reply : Reply)
    (budget : Nat) (point : curve.Point) : Nat :=
  if publicCheck point 0 then 0 else
    runWork mode prices seeds reply order budget (publicCheck point) 52 0 [] 0

def streamingRecover (mode : Mode) (seeds : Seeds) (reply : Reply)
    (budget : Nat) (point : curve.Point) : Report :=
  P256StreamingRecovery.recover order budget (P256BoundedPattern.source mode seeds reply) (publicCheck point) 0

theorem streaming_result_exact (mode : Mode) (seeds : Seeds) (reply : Reply)
    (budget : Nat) (point : curve.Point) :
    streamingRecover mode seeds reply budget point =
      P256SignedRecoveryGroup.standardRecover budget (P256BoundedPattern.source mode seeds reply) point 0 := by
  simp only [streamingRecover, P256StreamingRecovery.recover_exact, P256SignedRecoveryGroup.standardRecover, publicCheck]

theorem recover_work_le_actual_attempts (mode : Mode) (prices : Prices) (seeds : Seeds) (reply : Reply)
    (budget : Nat) (point : curve.Point) :
    recoverWork mode prices seeds reply budget point ≤
      (streamingRecover mode seeds reply budget point).attempts * attemptPrice prices := by
  unfold recoverWork streamingRecover
  rw [P256StreamingRecovery.recover_exact]
  unfold recover
  cases zero : publicCheck point 0
  · simp only [Bool.false_eq_true, ↓reduceIte]
    exact run_work_le_actual_attempts mode prices seeds reply order budget (publicCheck point) 52 0 [] 0
  · simp only [↓reduceIte, Nat.zero_mul]; exact le_rfl

def totalWork (mode : Mode) (prices : Prices) (seeds : Seeds) (reply : Reply)
    (budget : Nat) (point : curve.Point) (publicPrice controllerPrice setupPrice : Nat) : Nat :=
  let report := streamingRecover mode seeds reply budget point
  recoverWork mode prices seeds reply budget point + report.publicTests * publicPrice +
    report.stages * controllerPrice + setupPrice

theorem complete_work_bound (mode : Mode) (prices : Prices) (seeds : Seeds) (reply : Reply)
    (budget : Nat) (point : curve.Point) (publicPrice controllerPrice setupPrice : Nat) :
    totalWork mode prices seeds reply budget point publicPrice controllerPrice setupPrice ≤
      (52 * budget) * attemptPrice prices + 1717 * publicPrice + 52 * controllerPrice + setupPrice := by
  have sourceBound := recover_work_le_actual_attempts mode prices seeds reply budget point
  have counts := P256StreamingRecovery.recover_work_bound order budget
    (P256BoundedPattern.source mode seeds reply) (publicCheck point) 0
  change (streamingRecover mode seeds reply budget point).stages ≤ 52 ∧
    (streamingRecover mode seeds reply budget point).attempts ≤ 52 * budget ∧
    (streamingRecover mode seeds reply budget point).oracleQueries ≤ (streamingRecover mode seeds reply budget point).attempts ∧
    (streamingRecover mode seeds reply budget point).publicTests ≤ 1717 at counts
  unfold totalWork
  nlinarith [Nat.mul_le_mul_right (attemptPrice prices) counts.2.1,
    Nat.mul_le_mul_right publicPrice counts.2.2.2,
    Nat.mul_le_mul_right controllerPrice counts.1]

theorem initial_supported_domain (mode : Mode) (seeds : Seeds) (reply : Reply)
    (budget : Nat) (point : curve.Point) :
    P256ProducerStorage.SafePrefixes order budget (P256BoundedPattern.source mode seeds reply)
      (publicCheck point) 52 0 [] 0 ∧
    P256ProducerStorage.CounterSafe mode seeds reply order budget (publicCheck point)
      (52 * budget) 52 0 [] 0 :=
  ⟨P256ProducerStorage.initial_prefixes_safe order budget (P256BoundedPattern.source mode seeds reply)
      (publicCheck point) 0,
    P256ProducerStorage.initial_counters_safe mode seeds reply order budget (publicCheck point)⟩

theorem streaming_no_wrong (mode : Mode) (seeds : Seeds) (reply : Reply)
    (budget secret : Nat) (point : curve.Point) (canonical : secret < order)
    (given : point = secret • generator) (candidate : Nat)
    (returned : (streamingRecover mode seeds reply budget point).key = some candidate) : candidate = secret := by
  rw [streaming_result_exact] at returned
  exact P256SignedRecoveryGroup.standard_manual_no_wrong budget secret point canonical given
    (P256BoundedPattern.source mode seeds reply) 0 candidate returned

theorem streaming_whole_failure_bound {Ω : Type*} [MeasurableSpace Ω]
    (P : MeasureTheory.Measure Ω) [MeasureTheory.IsProbabilityMeasure P]
    (mode : Mode) (seeds : Ω → Seeds) (reply : Ω → Reply)
    (block secret : Nat) (positive : 0 < block) (bounded : block ≤ 2 ^ 32)
    (point : curve.Point) (canonical : secret < order) (given : point = secret • generator)
    (error : ℝ) (errorNonnegative : 0 ≤ error) (errorBound : error ≤ (1 : ℝ) / 2 ^ 175)
    (law : P256SignedAdaptiveRecovery.AlongLaw P order (P256SignedReliabilityBudget.attempts block)
      (fun ω => P256BoundedPattern.source mode (seeds ω) (reply ω)) error
      (P256SignedReliabilityBudget.ratio block) (fun _ => 0) Set.univ [] 0 (P256SignedSequence.visible secret)) :
    P.real {ω | (streamingRecover mode (seeds ω) (reply ω)
      (P256SignedReliabilityBudget.attempts block) point).key ≠ some secret} ≤ (1 : ℝ) / 2 ^ 128 := by
  simp only [streaming_result_exact]
  exact P256SignedReliabilityGroup.whole_engineering_bound P block secret positive bounded point canonical given
    (fun ω => P256BoundedPattern.source mode (seeds ω) (reply ω)) (fun _ => 0) error errorNonnegative errorBound law

end Cryptopals.P256ProducerRecoveryWork
