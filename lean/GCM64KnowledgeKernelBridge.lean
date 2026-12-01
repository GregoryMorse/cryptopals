import GCM64OptimizedController

set_option autoImplicit false

/-! The hosts retain their raw `knowledge` rows, whereas the finite Lean
controller keeps a highest-pivot canonical basis. Equality of lists is too
strong. This file proves the shared kernel and candidate count survive the
same accepted suffix in both representations. -/
namespace Cryptopals.GCM64KnowledgeKernelBridge

open Cryptopals.GCM64OptimizedController
open Cryptopals.GCM64CandidateBasis

def SameKnowledge (hostRows controllerRows : List Nat) : Prop :=
  LinearMap.ker (equations hostRows) =
    LinearMap.ker (equations controllerRows)

theorem same_knowledge_count {hostRows controllerRows : List Nat}
    (same : SameKnowledge hostRows controllerRows) :
    count hostRows = count controllerRows := by
  rw [count_eq_nullity, count_eq_nullity]
  rw [same]

theorem append_suffix_same_knowledge {hostRows controllerRows : List Nat}
    (same : SameKnowledge hostRows controllerRows)
    (level : GCM64OptimizedSelection.Level) (tweak : Nat) :
    SameKnowledge (appendSuffix hostRows level tweak)
      (appendSuffix controllerRows level tweak) := by
  unfold SameKnowledge at same ⊢
  rw [suffix_kernel, suffix_kernel,
    GCM64RankRefinement.combined_kernel,
    GCM64RankRefinement.combined_kernel, same]

theorem raw_canonical_step_same_knowledge
    {hostRows controllerRows : List Nat}
    (same : SameKnowledge hostRows controllerRows)
    (level : GCM64OptimizedSelection.Level) (tweak : Nat) :
    SameKnowledge (appendSuffix hostRows level tweak)
      (canonical (appendSuffix controllerRows level tweak)) := by
  unfold SameKnowledge
  rw [canonical_kernel]
  exact append_suffix_same_knowledge same level tweak

theorem raw_canonical_step_count
    {hostRows controllerRows : List Nat}
    (same : SameKnowledge hostRows controllerRows)
    (level : GCM64OptimizedSelection.Level) (tweak : Nat) :
    count (appendSuffix hostRows level tweak) =
      count (canonical (appendSuffix controllerRows level tweak)) :=
  same_knowledge_count (raw_canonical_step_same_knowledge same level tweak)

def hostAfter : List Nat → List (GCM64OptimizedSelection.Level × Nat) → List Nat
  | rows, [] => rows
  | rows, (level, tweak) :: rest =>
      hostAfter (appendSuffix rows level tweak) rest

def controllerAfter : List Nat →
    List (GCM64OptimizedSelection.Level × Nat) → List Nat
  | rows, [] => rows
  | rows, (level, tweak) :: rest =>
      controllerAfter (canonical (appendSuffix rows level tweak)) rest

theorem shared_actions_preserve_knowledge
    (actions : List (GCM64OptimizedSelection.Level × Nat))
    (hostRows controllerRows : List Nat)
    (same : SameKnowledge hostRows controllerRows) :
    SameKnowledge (hostAfter hostRows actions)
      (controllerAfter controllerRows actions) := by
  induction actions generalizing hostRows controllerRows with
  | nil => exact same
  | cons action rest ih =>
      rcases action with ⟨level, tweak⟩
      simp only [hostAfter, controllerAfter]
      exact ih _ _ (raw_canonical_step_same_knowledge same level tweak)

theorem shared_actions_preserve_candidate_count
    (actions : List (GCM64OptimizedSelection.Level × Nat))
    (hostRows controllerRows : List Nat)
    (same : SameKnowledge hostRows controllerRows) :
    count (hostAfter hostRows actions) =
      count (controllerAfter controllerRows actions) :=
  same_knowledge_count (shared_actions_preserve_knowledge actions
    hostRows controllerRows same)

end Cryptopals.GCM64KnowledgeKernelBridge
