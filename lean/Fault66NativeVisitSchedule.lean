import Fault66NativeLoopSchedule
import Fault66DirectSampledTrace
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! Record the candidate-table positions in the order a source-shaped
bounded stage loop visits them. A stage consumes a prefix of its reserved
slots; on success the next stage begins, and on failure the schedule stops. -/
namespace Cryptopals.Fault66NativeVisitSchedule

open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.Fault66FullLoopCounts
open Cryptopals.Fault66NativeLoopSchedule
open Cryptopals.Fault66DirectSampledTrace

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

def stageVisits (stage used : Nat) : List Nat :=
  (List.range used).map (fun trial => stage * attempts + trial)

theorem stage_visits_length (stage used : Nat) :
    (stageVisits stage used).length = used := by
  simp [stageVisits]

def nativeVisits {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) : Nat → Nat → List Nat
  | 0, _ => []
  | remaining + 1, stage =>
      let head := scanWithCounts (target stage) (observe stage)
        (points stage)
      let current := stageVisits stage head.2.1
      match head.1 with
      | none => current
      | some _ => current ++ nativeVisits points target observe
          remaining (stage + 1)

theorem native_visits_length_eq_counted {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (remaining stage : Nat) :
    (nativeVisits points target observe remaining stage).length =
      (recoverStagesWithCounts points target observe remaining stage).2.1 := by
  induction remaining generalizing stage with
  | zero => rfl
  | succ previous ih =>
      let head := scanWithCounts (target stage) (observe stage)
        (points stage)
      cases found : head.1 with
      | none =>
          simp [nativeVisits, recoverStagesWithCounts, head, found,
            stage_visits_length]
      | some bit =>
          simp [nativeVisits, recoverStagesWithCounts, head, found,
            stage_visits_length, ih]

theorem native_visits_length_eq_loop {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (remaining stage : Nat) (known : List Bool) :
    (nativeVisits points target observe remaining stage).length =
      (nativeLoop points target observe remaining stage known 0 0).2.1 := by
  rw [native_visits_length_eq_counted,
    native_loop_eq_counted]
  simp

theorem stage_visit_is_indexed_slot (stage : Fin 123)
    (used : Nat) (within : used ≤ attempts) (index : Nat) :
    index ∈ stageVisits stage.val used ↔
      ∃ trial : Fin used,
        index = (slot stage
          ⟨trial.val, lt_of_lt_of_le trial.isLt within⟩).val := by
  simp only [stageVisits, List.mem_map, List.mem_range]
  constructor
  · rintro ⟨trial, short, rfl⟩
    exact ⟨⟨trial, short⟩, rfl⟩
  · rintro ⟨trial, rfl⟩
    exact ⟨trial.val, trial.isLt, rfl⟩

theorem stage_visits_in_allocated_range (stage : Fin 123)
    (used : Nat) (within : used ≤ attempts) (index : Nat)
    (visited : index ∈ stageVisits stage.val used) :
    index < Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials := by
  obtain ⟨trial, rfl⟩ :=
    (stage_visit_is_indexed_slot stage used within index).mp visited
  exact (slot stage ⟨trial.val, lt_of_lt_of_le trial.isLt within⟩).isLt

theorem native_visit_is_indexed_slot {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (pointCap : ∀ stage, (points stage).length ≤ attempts)
    (remaining stage : Nat) (within : stage + remaining ≤ 123)
    (index : Nat)
    (visited : index ∈ nativeVisits points target observe remaining stage) :
    ∃ sourceStage : Fin 123, ∃ trial : Fin attempts,
      index = (slot sourceStage trial).val := by
  induction remaining generalizing stage with
  | zero => simp [nativeVisits] at visited
  | succ previous ih =>
      let head := scanWithCounts (target stage) (observe stage)
        (points stage)
      have countCap : head.2.1 ≤ attempts :=
        (scan_with_counts_bounds (target stage) (observe stage)
          (points stage)).2.trans (pointCap stage)
      have stageBound : stage < 123 := by omega
      have nextBound : stage + 1 + previous ≤ 123 := by omega
      cases found : head.1 with
      | none =>
          have current : index ∈ stageVisits stage head.2.1 := by
            simpa only [nativeVisits, head, found] using visited
          obtain ⟨trial, equal⟩ :=
            (stage_visit_is_indexed_slot ⟨stage, stageBound⟩
              head.2.1 countCap index).mp current
          exact ⟨⟨stage, stageBound⟩,
            ⟨trial.val, lt_of_lt_of_le trial.isLt countCap⟩, equal⟩
      | some bit =>
          have split : index ∈ stageVisits stage head.2.1 ∨
              index ∈ nativeVisits points target observe previous
                (stage + 1) := by
            simpa only [nativeVisits, head, found, List.mem_append] using visited
          rcases split with current | later
          · obtain ⟨trial, equal⟩ :=
              (stage_visit_is_indexed_slot ⟨stage, stageBound⟩
                head.2.1 countCap index).mp current
            exact ⟨⟨stage, stageBound⟩,
              ⟨trial.val, lt_of_lt_of_le trial.isLt countCap⟩, equal⟩
          · exact ih (stage + 1) nextBound later

theorem native_visits_in_allocated_range {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (pointCap : ∀ stage, (points stage).length ≤ attempts)
    (remaining stage : Nat) (within : stage + remaining ≤ 123)
    (index : Nat)
    (visited : index ∈ nativeVisits points target observe remaining stage) :
    index < Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials := by
  obtain ⟨sourceStage, trial, equal⟩ :=
    native_visit_is_indexed_slot points target observe pointCap
      remaining stage within index visited
  rw [equal]
  exact (slot sourceStage trial).isLt

end Cryptopals.Fault66NativeVisitSchedule
