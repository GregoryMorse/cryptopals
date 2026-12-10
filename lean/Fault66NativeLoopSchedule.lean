import Fault66FullLoopCounts
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Tail-recursive 123-stage control with bit append and accumulated work,
matching the Python/C# bounded-loop shape. The point source and observation
functions are parameters; mapping the actual host functions is separate. -/
namespace Cryptopals.Fault66NativeLoopSchedule

open Cryptopals.FaultOracle
open Cryptopals.Fault66BoundedStageControl
open Cryptopals.Fault66FirstSuccessCost
open Cryptopals.Fault66FullLoopCounts

/-- With a leading one-bit prefix, the Python/C# 125-bit loop guard holds
exactly for the 123 stages numbered 0 through 122. -/
theorem full_width_guard (stage : Nat) :
    (1 + stage < 125 - 1) ↔ stage < 123 := by
  omega

def nativeLoop {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) :
    Nat → Nat → List Bool → Nat → Nat → Option (List Bool) × Nat × Nat
  | 0, _, known, candidates, queries =>
      (some known, candidates, queries)
  | remaining + 1, stage, known, candidates, queries =>
      let head := scanWithCounts (target stage) (observe stage)
        (points stage)
      match head.1 with
      | none =>
          (none, candidates + head.2.1, queries + head.2.2)
      | some bit =>
          nativeLoop points target observe remaining (stage + 1)
            (known ++ [bit]) (candidates + head.2.1)
            (queries + head.2.2)

theorem native_loop_eq_counted {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool)
    (remaining stage : Nat) (known : List Bool)
    (candidates queries : Nat) :
    nativeLoop points target observe remaining stage known
      candidates queries =
      ((recoverStagesWithCounts points target observe remaining stage).1.map
        (known ++ ·),
       candidates +
         (recoverStagesWithCounts points target observe remaining stage).2.1,
       queries +
         (recoverStagesWithCounts points target observe remaining stage).2.2) := by
  induction remaining generalizing stage known candidates queries with
  | zero => simp [nativeLoop, recoverStagesWithCounts]
  | succ previous ih =>
      let head := scanWithCounts (target stage) (observe stage)
        (points stage)
      cases found : head.1 with
      | none =>
          simp [nativeLoop, recoverStagesWithCounts, head, found]
      | some bit =>
          have tail := ih (stage + 1) (known ++ [bit])
            (candidates + head.2.1) (queries + head.2.2)
          simp [nativeLoop, recoverStagesWithCounts, head, found,
            tail, List.append_assoc, Nat.add_assoc, Function.comp_def]

theorem native_loop_from_start {G : Type}
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) :
    nativeLoop points target observe 123 0 [] 0 0 =
      recoverStagesWithCounts points target observe 123 0 := by
  simpa using native_loop_eq_counted points target observe
    123 0 [] 0 0

def nativeScalarResult {G : Type} [AddCommGroup G] [DecidableEq G]
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (base publicPoint : G) :
    Option Nat × Nat × Nat :=
  let stages := nativeLoop points target observe 123 0 [] 0 0
  (stages.1.bind fun bits =>
      (finalBitFromPublic base (coefficient 1 bits) publicPoint).map
        fun bit => 2 * coefficient 1 bits + if bit then 1 else 0,
    stages.2.1, stages.2.2)

theorem native_scalar_result_eq_counted
    {G : Type} [AddCommGroup G] [DecidableEq G]
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (base publicPoint : G) :
    nativeScalarResult points target observe base publicPoint =
      recoverScalarWithCounts points target observe base publicPoint := by
  simp only [nativeScalarResult, recoverScalarWithCounts,
    native_loop_from_start]

theorem native_scalar_result_work
    {G : Type} [AddCommGroup G] [DecidableEq G]
    (points : Nat → List G) (target : Nat → G → Option Bool)
    (observe : Nat → G → Bool) (base publicPoint : G)
    (cap : Nat) (pointCap : ∀ stage, (points stage).length ≤ cap) :
    (nativeScalarResult points target observe base publicPoint).2.2 ≤
      (nativeScalarResult points target observe base publicPoint).2.1 ∧
    (nativeScalarResult points target observe base publicPoint).2.1 ≤
      123 * cap := by
  rw [native_scalar_result_eq_counted]
  exact recover_scalar_with_counts_bounds points target observe
    base publicPoint cap pointCap

end Cryptopals.Fault66NativeLoopSchedule
