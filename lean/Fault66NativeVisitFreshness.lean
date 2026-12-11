import Fault66NativeVisitSchedule
import Mathlib.Data.List.Sort
import Lean.Elab.Tactic.Omega

set_option autoImplicit false
set_option Elab.async false

/-! The bounded source-shaped candidate loop never revisits a reserved
stage/trial table. Its chronological table indices increase strictly even
when a stage stops early or the complete loop stops at a missing stage. -/
namespace Cryptopals.Fault66NativeVisitFreshness

open Cryptopals.Fault66NativeVisitSchedule
open Cryptopals.Fault66FullLoopCounts
open Cryptopals.Fault66FirstSuccessCost

private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem stage_visits_pairwise (stage used : Nat) :
    (stageVisits stage used).Pairwise (· < ·) := by
  unfold stageVisits
  rw [List.pairwise_map]
  exact List.pairwise_lt_range.imp (by
    intro first second earlier
    omega)

theorem stage_visit_lower (stage used index : Nat)
    (visited : index ∈ stageVisits stage used) :
    stage * attempts ≤ index := by
  obtain ⟨trial, _, rfl⟩ :=
    List.mem_map.mp (show index ∈
      (List.range used).map (fun trial => stage * attempts + trial) from visited)
  omega

theorem stage_visit_upper (stage used index : Nat)
    (usedCap : used ≤ attempts)
    (visited : index ∈ stageVisits stage used) :
    index < (stage + 1) * attempts := by
  obtain ⟨trial, trialBound, rfl⟩ :=
    List.mem_map.mp (show index ∈
      (List.range used).map (fun trial => stage * attempts + trial) from visited)
  have short : trial < used := List.mem_range.mp trialBound
  simp only [Nat.add_mul, one_mul]
  omega

theorem native_visits_lower {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (remaining stage index : Nat)
    (visited : index ∈ nativeVisits points target observe remaining stage) :
    stage * attempts ≤ index := by
  induction remaining generalizing stage with
  | zero => simp [nativeVisits] at visited
  | succ previous ih =>
      let head := scanWithCounts (target stage) (observe stage)
        (points stage)
      cases found : head.1 with
      | none =>
          have current : index ∈ stageVisits stage head.2.1 := by
            simpa only [nativeVisits, head, found] using visited
          exact stage_visit_lower stage head.2.1 index current
      | some bit =>
          have split : index ∈ stageVisits stage head.2.1 ∨
              index ∈ nativeVisits points target observe previous
                (stage + 1) := by
            simpa only [nativeVisits, head, found, List.mem_append] using visited
          rcases split with current | later
          · exact stage_visit_lower stage head.2.1 index current
          · have lower := ih (stage + 1) later
            have step : stage * attempts ≤
                (stage + 1) * attempts := by
              simp only [Nat.add_mul, one_mul]
              omega
            omega

theorem native_visits_pairwise {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (pointCap : ∀ stage, (points stage).length ≤ attempts)
    (remaining stage : Nat) :
    (nativeVisits points target observe remaining stage).Pairwise
      (· < ·) := by
  induction remaining generalizing stage with
  | zero => simp [nativeVisits]
  | succ previous ih =>
      let head := scanWithCounts (target stage) (observe stage)
        (points stage)
      have countCap : head.2.1 ≤ attempts :=
        (scan_with_counts_bounds (target stage) (observe stage)
          (points stage)).2.trans (pointCap stage)
      cases found : head.1 with
      | none =>
          simpa only [nativeVisits, head, found] using
            stage_visits_pairwise stage head.2.1
      | some bit =>
          have across : ∀ first ∈ stageVisits stage head.2.1,
              ∀ second ∈ nativeVisits points target observe previous
                (stage + 1), first < second := by
            intro first firstVisited second secondVisited
            have upper := stage_visit_upper stage head.2.1 first
              countCap firstVisited
            have lower := native_visits_lower points target observe
              previous (stage + 1) second secondVisited
            omega
          have joined :
              (stageVisits stage head.2.1 ++
                nativeVisits points target observe previous (stage + 1)).Pairwise
                  (· < ·) :=
            List.pairwise_append.mpr
              ⟨stage_visits_pairwise stage head.2.1,
                ih (stage + 1), across⟩
          simpa only [nativeVisits, head, found] using joined

theorem native_visits_nodup {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (pointCap : ∀ stage, (points stage).length ≤ attempts)
    (remaining stage : Nat) :
    (nativeVisits points target observe remaining stage).Nodup := by
  exact (native_visits_pairwise points target observe pointCap
    remaining stage).nodup

end Cryptopals.Fault66NativeVisitFreshness
