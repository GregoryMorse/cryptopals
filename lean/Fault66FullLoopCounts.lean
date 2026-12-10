import Fault66FirstSuccessCost
import Fault66BoundedStageControl
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! A short-circuit multi-stage scanner that accumulates candidate and
oracle-query counts only for stages actually reached. A missing stage stops
the computation, matching the bounded host loops' no-fallback control. -/
namespace Cryptopals.Fault66FullLoopCounts

open Cryptopals.FaultOracle
open Cryptopals.Fault66BoundedStageControl
open Cryptopals.Fault66FirstSuccessCost

def recoverStagesWithCounts {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) :
    Nat → Nat → Option (List Bool) × Nat × Nat
  | 0, _ => (some [], 0, 0)
  | remaining + 1, stage =>
      let head := scanWithCounts (target stage) (observe stage)
        (points stage)
      match head.1 with
      | none => (none, head.2.1, head.2.2)
      | some bit =>
          let tail := recoverStagesWithCounts points target observe
            remaining (stage + 1)
          (tail.1.map (bit :: ·), head.2.1 + tail.2.1,
            head.2.2 + tail.2.2)

theorem recover_stages_with_counts_result {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (remaining stage : Nat) :
    (recoverStagesWithCounts points target observe remaining stage).1 =
      recoverStages points target observe remaining stage := by
  induction remaining generalizing stage with
  | zero => rfl
  | succ previous ih =>
      have head := scan_with_counts_result
        (target stage) (observe stage) (points stage)
      cases found : (scanWithCounts (target stage) (observe stage)
        (points stage)).1 with
      | none => simp [recoverStagesWithCounts, recoverStages, found,
          ← head]
      | some bit =>
          simp [recoverStagesWithCounts, recoverStages, found,
            ← head, ih]

theorem recover_stages_with_counts_bounds {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (cap : Nat)
    (pointCap : ∀ stage, (points stage).length ≤ cap)
    (remaining stage : Nat) :
    (recoverStagesWithCounts points target observe remaining stage).2.2 ≤
      (recoverStagesWithCounts points target observe remaining stage).2.1 ∧
    (recoverStagesWithCounts points target observe remaining stage).2.1 ≤
      remaining * cap := by
  induction remaining generalizing stage with
  | zero => simp [recoverStagesWithCounts]
  | succ previous ih =>
      have headBounds := scan_with_counts_bounds
        (target stage) (observe stage) (points stage)
      have headCap :
          (scanWithCounts (target stage) (observe stage)
            (points stage)).2.1 ≤ cap :=
        headBounds.2.trans (pointCap stage)
      have tailBounds := ih (stage + 1)
      cases found : (scanWithCounts (target stage) (observe stage)
        (points stage)).1 with
      | none =>
          simp only [recoverStagesWithCounts, found,
            Nat.succ_mul]
          omega
      | some bit =>
          simp only [recoverStagesWithCounts, found,
            Nat.succ_mul]
          omega

def recoverScalarWithCounts {G : Type} [AddCommGroup G] [DecidableEq G]
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (base publicPoint : G) :
    Option Nat × Nat × Nat :=
  let stages := recoverStagesWithCounts points target observe 123 0
  (stages.1.bind fun bits =>
      (finalBitFromPublic base (coefficient 1 bits) publicPoint).map
        fun bit => 2 * coefficient 1 bits + if bit then 1 else 0,
    stages.2.1, stages.2.2)

theorem recover_scalar_with_counts_result
    {G : Type} [AddCommGroup G] [DecidableEq G]
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (base publicPoint : G) :
    (recoverScalarWithCounts points target observe base publicPoint).1 =
      recoverScalar points target observe base publicPoint := by
  change
    (recoverStagesWithCounts points target observe 123 0).1.bind
      (fun bits =>
        (finalBitFromPublic base (coefficient 1 bits) publicPoint).map
          fun bit => 2 * coefficient 1 bits + if bit then 1 else 0) =
      (recoverStages points target observe 123 0).bind
        (fun bits =>
          (finalBitFromPublic base (coefficient 1 bits) publicPoint).map
            fun bit => 2 * coefficient 1 bits + if bit then 1 else 0)
  rw [recover_stages_with_counts_result]

theorem recover_scalar_with_counts_bounds
    {G : Type} [AddCommGroup G] [DecidableEq G]
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (base publicPoint : G)
    (cap : Nat) (pointCap : ∀ stage, (points stage).length ≤ cap) :
    (recoverScalarWithCounts points target observe base publicPoint).2.2 ≤
      (recoverScalarWithCounts points target observe base publicPoint).2.1 ∧
    (recoverScalarWithCounts points target observe base publicPoint).2.1 ≤
      123 * cap := by
  exact recover_stages_with_counts_bounds points target observe cap
    pointCap 123 0

end Cryptopals.Fault66FullLoopCounts
