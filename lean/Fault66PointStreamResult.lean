import Fault66CausalScanBridge
import Fault66NativeLoopSchedule
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! Replay the source-shaped stage loop from exactly the candidate points it
    visited. This isolates recovered bits and both counters from every
    unvisited candidate position. -/
namespace Cryptopals.Fault66PointStreamResult

open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.Fault66CausalScanBridge
open Cryptopals.Fault66NativeLoopSchedule
open Cryptopals.FaultOracle

structure PointAccum where
  stage : Nat
  known : List Bool
  candidates : Nat
  queries : Nat

def step {G : Type} (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (state : PointAccum) (point : G) :
    PointAccum :=
  match target state.stage point with
  | none =>
      { stage := state.stage, known := state.known,
        candidates := state.candidates + 1, queries := state.queries }
  | some bit =>
      if observe state.stage point then
        { stage := state.stage + 1, known := state.known ++ [!bit],
          candidates := state.candidates + 1,
          queries := state.queries + 1 }
      else
        { stage := state.stage, known := state.known,
          candidates := state.candidates + 1,
          queries := state.queries + 1 }

def stageOutcome (stage : Nat) (known : List Bool)
    (candidates queries : Nat) (head : Option Bool × Nat × Nat) :
    PointAccum :=
  { stage := stage + (if head.1.isSome then 1 else 0),
    known := known ++ head.1.toList,
    candidates := candidates + head.2.1,
    queries := queries + head.2.2 }

private theorem take_one_plus_cons {G : Type} (point : G)
    (rest : List G) (count : Nat) :
    (point :: rest).take (1 + count) = point :: rest.take count := by
  rw [Nat.add_comm 1 count]
  exact List.take_succ_cons

theorem fold_stage_prefix {G : Type}
    (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (tape : List G) (stage : Nat) (known : List Bool)
    (candidates queries : Nat) :
    let head := scanWithCounts (target stage) (observe stage) tape
    (tape.take head.2.1).foldl (step target observe)
        ⟨stage, known, candidates, queries⟩ =
      stageOutcome stage known candidates queries head := by
  induction tape generalizing known candidates queries with
  | nil => simp [scanWithCounts, stageOutcome]
  | cons point rest ih =>
      cases classified : target stage point with
      | none =>
          have tail := ih known (candidates + 1) queries
          simpa [scanWithCounts, classified, step, stageOutcome,
            take_one_plus_cons, List.foldl_cons, Nat.add_assoc,
            Nat.add_comm, Nat.add_left_comm] using tail
      | some bit =>
          cases accepted : observe stage point with
          | false =>
              have tail := ih known (candidates + 1) (queries + 1)
              simpa [scanWithCounts, classified, accepted, step,
                stageOutcome, take_one_plus_cons, List.foldl_cons,
                Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using tail
          | true =>
              simp [scanWithCounts, classified, accepted, step,
                stageOutcome]

theorem fold_native_point_stream {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (remaining stage : Nat) (known : List Bool)
    (candidates queries : Nat) :
    let state :=
      (nativePointStream points target observe remaining stage).foldl
        (step target observe)
        ⟨stage, known, candidates, queries⟩
    let result := nativeLoop points target observe remaining stage
      known candidates queries
    state.candidates = result.2.1 ∧
      state.queries = result.2.2 ∧
      state.stage ≤ stage + remaining ∧
      (result.1.isSome = true ↔ state.stage = stage + remaining) ∧
      ∀ bits, result.1 = some bits → state.known = bits := by
  induction remaining generalizing stage known candidates queries with
  | zero =>
      simp [nativePointStream, nativeLoop]
  | succ previous ih =>
      let tape := points stage
      let head := scanWithCounts (target stage) (observe stage) tape
      let current := tape.take head.2.1
      have headFold : current.foldl (step target observe)
          ⟨stage, known, candidates, queries⟩ =
          stageOutcome stage known candidates queries head := by
        simpa only [current, head] using
          fold_stage_prefix target observe tape stage known
            candidates queries
      cases found : head.1 with
      | none =>
          have outcome : stageOutcome stage known candidates queries head =
              ⟨stage, known, candidates + head.2.1,
                queries + head.2.2⟩ := by
            simp [stageOutcome, found]
          have streamEq :
              nativePointStream points target observe (previous + 1) stage =
                current := by
            change (match head.1 with
              | none => current
              | some _ => current ++
                  nativePointStream points target observe previous (stage + 1)) =
                current
            rw [found]
          have loopEq :
              nativeLoop points target observe (previous + 1) stage
                known candidates queries =
                (none, candidates + head.2.1,
                  queries + head.2.2) := by
            change (match head.1 with
              | none => (none, candidates + head.2.1,
                  queries + head.2.2)
              | some bit => nativeLoop points target observe previous
                  (stage + 1) (known ++ [bit])
                  (candidates + head.2.1)
                  (queries + head.2.2)) = _
            rw [found]
          simp only [streamEq, loopEq]
          rw [headFold, outcome]
          simp
      | some bit =>
          have outcome : stageOutcome stage known candidates queries head =
              ⟨stage + 1, known ++ [bit],
                candidates + head.2.1, queries + head.2.2⟩ := by
            simp [stageOutcome, found]
          have tail := ih (stage + 1) (known ++ [bit])
            (candidates + head.2.1) (queries + head.2.2)
          have streamEq :
              nativePointStream points target observe (previous + 1) stage =
                current ++
                  nativePointStream points target observe previous (stage + 1) := by
            change (match head.1 with
              | none => current
              | some _ => current ++
                  nativePointStream points target observe previous (stage + 1)) = _
            rw [found]
          have loopEq :
              nativeLoop points target observe (previous + 1) stage
                known candidates queries =
                nativeLoop points target observe previous (stage + 1)
                  (known ++ [bit]) (candidates + head.2.1)
                  (queries + head.2.2) := by
            change (match head.1 with
              | none => (none, candidates + head.2.1,
                  queries + head.2.2)
              | some bit => nativeLoop points target observe previous
                  (stage + 1) (known ++ [bit])
                  (candidates + head.2.1)
                  (queries + head.2.2)) = _
            rw [found]
          simp only [streamEq, loopEq, List.foldl_append]
          rw [headFold, outcome]
          simpa only [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm]
            using tail

def streamScalarResult {G : Type} [AddCommGroup G] [DecidableEq G]
    (target : Nat → G → Option Bool) (observe : Nat → G → Bool)
    (base publicPoint : G) (stream : List G) :
    Option Nat × Nat × Nat :=
  let state := stream.foldl (step target observe) ⟨0, [], 0, 0⟩
  (if state.stage = 123 then
      (finalBitFromPublic base (coefficient 1 state.known) publicPoint).map
        (fun bit => 2 * coefficient 1 state.known + if bit then 1 else 0)
    else none,
   state.candidates, state.queries)

theorem native_scalar_result_from_point_stream
    {G : Type} [AddCommGroup G] [DecidableEq G]
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (base publicPoint : G) :
    nativeScalarResult points target observe base publicPoint =
      streamScalarResult target observe base publicPoint
        (nativePointStream points target observe 123 0) := by
  let state :=
    (nativePointStream points target observe 123 0).foldl
      (step target observe) ⟨0, [], 0, 0⟩
  let result := nativeLoop points target observe 123 0 [] 0 0
  have folded := fold_native_point_stream points target observe
    123 0 [] 0 0
  change state.candidates = result.2.1 ∧
    state.queries = result.2.2 ∧
    state.stage ≤ 123 ∧
    (result.1.isSome = true ↔ state.stage = 123) ∧
    ∀ bits, result.1 = some bits → state.known = bits at folded
  obtain ⟨candidateEq, queryEq, _, finishedEq, knownEq⟩ := folded
  change
    (result.1.bind fun bits =>
        (finalBitFromPublic base (coefficient 1 bits) publicPoint).map
          (fun bit => 2 * coefficient 1 bits + if bit then 1 else 0),
      result.2.1, result.2.2) =
    (if state.stage = 123 then
        (finalBitFromPublic base (coefficient 1 state.known) publicPoint).map
          (fun bit =>
            2 * coefficient 1 state.known + if bit then 1 else 0)
      else none,
     state.candidates, state.queries)
  cases found : result.1 with
  | none =>
      have notFinished : state.stage ≠ 123 := by
        intro finished
        have someResult := finishedEq.mpr finished
        simp [found] at someResult
      simp [notFinished, candidateEq, queryEq]
  | some bits =>
      have finished : state.stage = 123 :=
        finishedEq.mp (by simp [found])
      have bitsEq := knownEq bits found
      simp [finished, candidateEq, queryEq, bitsEq]

end Cryptopals.Fault66PointStreamResult
