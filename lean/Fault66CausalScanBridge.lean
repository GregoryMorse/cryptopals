import Fault66CausalPointController
import Fault66FirstSuccessCost
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! One-stage bridge between the recursive short-circuit scan and the
    online stage/trial state machine. Only the consumed prefix is folded. -/
namespace Cryptopals.Fault66CausalScanBridge

open Cryptopals.Fault66CausalPointController
open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.FiniteAdaptiveStreamReplay

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem fold_consumed_stage
    {G : Type} (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (stage trial : Nat) (tape : List G)
    (stageBound : stage < 123)
    (fits : trial + tape.length ≤ attempts) :
    (tape.take (scanWithCounts (target stage) (observe stage) tape).2.1).foldl
        (advance target observe) (stage, trial) =
      match (scanWithCounts (target stage) (observe stage) tape).1 with
      | none => (stage, trial + tape.length)
      | some _ => (stage + 1, 0) := by
  induction tape generalizing trial with
  | nil => simp [scanWithCounts]
  | cons point rest ih =>
      have takeHead (n : Nat) : (point :: rest).take (1 + n) =
          point :: rest.take n := by
        simpa only [Nat.add_comm 1 n] using
          (List.take_succ_cons (a := point) (as := rest) (i := n))
      have trialBound : trial < attempts := by
        simp only [List.length_cons] at fits
        omega
      have live : active (stage, trial) = true := by
        simp [active, stageBound, trialBound]
      have tailFits : trial + 1 + rest.length ≤ attempts := by
        simp only [List.length_cons] at fits
        omega
      cases classified : target stage point with
      | none =>
          have first := other_point_advances_trial target observe
            (stage, trial) point live (Or.inl classified)
          have restEq := ih (trial + 1) tailFits
          simpa [scanWithCounts, classified, takeHead,
            List.foldl_cons, first, Nat.add_assoc, Nat.add_comm,
            Nat.add_left_comm] using restEq
      | some bit =>
          cases accepted : observe stage point with
          | true =>
              have first := accepted_point_advances_stage target observe
                (stage, trial) point live ⟨bit, classified⟩ accepted
              simp [scanWithCounts, classified, accepted,
                first]
          | false =>
              have first := other_point_advances_trial target observe
                (stage, trial) point live (Or.inr accepted)
              have restEq := ih (trial + 1) tailFits
              simpa [scanWithCounts, classified, accepted,
                takeHead, List.foldl_cons, first,
                Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using restEq

def stageVisitsFrom (stage trial used : Nat) : List Nat :=
  (List.range' trial used).map (fun i => stage * attempts + i)

theorem visits_consumed_stage
    {G : Type} (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (stage trial : Nat) (history tape : List G)
    (stateEq : stateAfter target observe history = (stage, trial))
    (stageBound : stage < 123)
    (fits : trial + tape.length ≤ attempts) :
    visitsFromValues (nextSlot target observe) history
        (tape.take (scanWithCounts (target stage) (observe stage) tape).2.1) =
      stageVisitsFrom stage trial
        (scanWithCounts (target stage) (observe stage) tape).2.1 := by
  induction tape generalizing history trial with
  | nil => simp [scanWithCounts, visitsFromValues, stageVisitsFrom]
  | cons point rest ih =>
      have takeHead (n : Nat) : (point :: rest).take (1 + n) =
          point :: rest.take n := by
        simpa only [Nat.add_comm 1 n] using
          (List.take_succ_cons (a := point) (as := rest) (i := n))
      have trialBound : trial < attempts := by
        simp only [List.length_cons] at fits
        omega
      have live : active (stage, trial) = true := by
        simp [active, stageBound, trialBound]
      have chosen : nextSlot target observe history =
          some (stage * attempts + trial) := by
        simp [nextSlot, stateEq, live]
      have tailFits : trial + 1 + rest.length ≤ attempts := by
        simp only [List.length_cons] at fits
        omega
      cases classified : target stage point with
      | none =>
          have first := other_point_advances_trial target observe
            (stage, trial) point live (Or.inl classified)
          have nextState : stateAfter target observe (history ++ [point]) =
              (stage, trial + 1) := by
            rw [state_after_append, stateEq, first]
          have restEq := ih (trial + 1) (history ++ [point]) nextState tailFits
          simpa [scanWithCounts, classified, takeHead, visitsFromValues,
            chosen, stageVisitsFrom, List.range'_succ, Nat.add_assoc] using restEq
      | some bit =>
          cases accepted : observe stage point with
          | true =>
              simp [scanWithCounts, classified, accepted,
                visitsFromValues, chosen, stageVisitsFrom, List.range'_succ]
          | false =>
              have first := other_point_advances_trial target observe
                (stage, trial) point live (Or.inr accepted)
              have nextState : stateAfter target observe (history ++ [point]) =
                  (stage, trial + 1) := by
                rw [state_after_append, stateEq, first]
              have restEq := ih (trial + 1) (history ++ [point]) nextState tailFits
              simpa [scanWithCounts, classified, accepted, takeHead,
                visitsFromValues, chosen, stageVisitsFrom, List.range'_succ,
                Nat.add_assoc] using restEq

theorem visits_append_of_full {α : Type*}
    (next : List α → Option Nat) (history first second : List α)
    (full : (visitsFromValues next history first).length = first.length) :
    visitsFromValues next history (first ++ second) =
      visitsFromValues next history first ++
        visitsFromValues next (history ++ first) second := by
  induction first generalizing history with
  | nil => simp [visitsFromValues]
  | cons value rest ih =>
      cases chosen : next history with
      | none => simp [visitsFromValues, chosen] at full
      | some slot =>
          have tailFull :
              (visitsFromValues next (history ++ [value]) rest).length =
                rest.length := by
            simpa [visitsFromValues, chosen] using full
          simpa [visitsFromValues, chosen, List.append_assoc] using
            congrArg (slot :: ·)
              (ih (history ++ [value]) tailFull)

def nativePointStream {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) : Nat → Nat → List G
  | 0, _ => []
  | remaining + 1, stage =>
      let tape := points stage
      let head := scanWithCounts (target stage) (observe stage) tape
      let current := tape.take head.2.1
      match head.1 with
      | none => current
      | some _ => current ++
          nativePointStream points target observe remaining (stage + 1)

theorem native_point_stream_visits
    {G : Type} (points : Nat → List G)
    (target : Nat → G → Option Bool) (observe : Nat → G → Bool)
    (pointCap : ∀ stage, stage < 123 →
      (points stage).length ≤ attempts)
    (remaining stage : Nat) (history : List G)
    (stateEq : stateAfter target observe history = (stage, 0))
    (within : stage + remaining ≤ 123) :
    visitsFromValues (nextSlot target observe) history
        (nativePointStream points target observe remaining stage) =
      Cryptopals.Fault66NativeVisitSchedule.nativeVisits
        points target observe remaining stage := by
  induction remaining generalizing stage history with
  | zero => simp [nativePointStream, Cryptopals.Fault66NativeVisitSchedule.nativeVisits,
      visitsFromValues]
  | succ previous ih =>
      let tape := points stage
      let head := scanWithCounts (target stage) (observe stage) tape
      let current := tape.take head.2.1
      have stageBound : stage < 123 := by omega
      have fits : 0 + tape.length ≤ attempts := by
        simpa [tape] using pointCap stage stageBound
      have stageEq := visits_consumed_stage target observe stage 0
        history tape stateEq stageBound fits
      have currentVisits :
          visitsFromValues (nextSlot target observe) history current =
            Cryptopals.Fault66NativeVisitSchedule.stageVisits stage head.2.1 := by
        simpa [current, head, stageVisitsFrom,
          Cryptopals.Fault66NativeVisitSchedule.stageVisits,
          List.range_eq_range'] using stageEq
      have fullStage :
          (visitsFromValues (nextSlot target observe) history current).length =
            current.length := by
        rw [currentVisits]
        simpa only [Cryptopals.Fault66NativeVisitSchedule.stageVisits,
          List.length_map, List.length_range, current,
          List.length_take] using
            (Nat.min_eq_left
              ((scan_with_counts_bounds (target stage) (observe stage) tape).2)).symm
      have nextState :
          stateAfter target observe (history ++ current) =
            match head.1 with
            | none => (stage, tape.length)
            | some _ => (stage + 1, 0) := by
        calc
          stateAfter target observe (history ++ current) =
              current.foldl (advance target observe)
                (stateAfter target observe history) := by
              simp [stateAfter, List.foldl_append]
          _ = _ := by
              rw [stateEq]
              simpa [current, head] using
                fold_consumed_stage target observe stage 0 tape stageBound fits
      cases found : head.1 with
      | none =>
          simpa [nativePointStream,
            Cryptopals.Fault66NativeVisitSchedule.nativeVisits,
            tape, head, current, found] using currentVisits
      | some bit =>
          have nextBound : stage + 1 + previous ≤ 123 := by omega
          have nextStateEq :
              stateAfter target observe (history ++ current) =
                (stage + 1, 0) := by simpa [found] using nextState
          have tailEq := ih (stage + 1) (history ++ current)
            nextStateEq nextBound
          have joined := visits_append_of_full (nextSlot target observe)
            history current
            (nativePointStream points target observe previous (stage + 1))
            fullStage
          simpa [nativePointStream,
            Cryptopals.Fault66NativeVisitSchedule.nativeVisits,
            tape, head, current, found, joined, currentVisits] using tailEq

theorem initial_native_point_stream_visits
    {G : Type} (points : Nat → List G)
    (target : Nat → G → Option Bool) (observe : Nat → G → Bool)
    (pointCap : ∀ stage, stage < 123 →
      (points stage).length ≤ attempts) :
    visitsFromValues (nextSlot target observe) []
        (nativePointStream points target observe 123 0) =
      Cryptopals.Fault66NativeVisitSchedule.nativeVisits
        points target observe 123 0 := by
  exact native_point_stream_visits points target observe pointCap
    123 0 [] rfl (by omega)

end Cryptopals.Fault66CausalScanBridge
