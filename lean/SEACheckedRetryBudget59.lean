import SEACheckedRetryCompletion59

set_option autoImplicit false
set_option maxHeartbeats 1200000

/-! A finite restart budget for the actual checked SEA retry. The weight
counts both signs of an unsigned factor. Both factor and sign splits
conserve weight; unsuccessful parent scans are counted too. -/
namespace Cryptopals.SEACheckedRetryBudget59

open Polynomial SchoofSplitTermination SchoofComponentInvariant SchoofSplitComplexity
open SEAElkiesInstantiatedCallbacks SEAElkiesTotalCallbacks SEAElkiesPureGuards
open SEAElkiesSourceControlFlow SEAElkiesReachedTrajectory

noncomputable def checkedAttempt (p d : Nat) [Fact (Nat.Prime p)]
    {E : Type} [Field E] [IsAlgClosed E] (ctx : Context p E)
    (low : List (ZMod p)) (nonempty : low ≠ [])
    (component : RuntimeComponent (ZMod p)) : RuntimeAttempt ctx.curve component :=
  attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
    (fun child i => kernelCall p ctx.curve child ctx.a low nonempty i.val)
    (fun child pair => compare p ctx child pair) (fun child i => advance p ctx child i.val) component

theorem checked_attempts_le_twice_weight (p d : Nat) [Fact (Nat.Prime p)]
    {E : Type} [Field E] [IsAlgClosed E] (ctx : Context p E)
    (low : List (ZMod p)) (nonempty : low ≠ [])
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component) (normalized : RootNormalized component) :
    attempts ctx.curve (checkedAttempt p d ctx low nonempty) component ≤ 2*weight component-1 := by
  induction component using (measure RuntimeComponent.rank).wf.induction with
  | h component ih =>
    have positive := weight_positive ctx.original ctx.curve component valid
    cases stepped : checkedAttempt p d ctx low nonempty component with
    | failed =>
      rw [attempts,stepped]
      dsimp only
      omega
    | result scalar =>
      rw [attempts,stepped]
      dsimp only
      omega
    | split children =>
      obtain ⟨preserved,leftRoot,rightRoot⟩ :=
        SEAElkiesCheckedAttemptSplit.attempt_split_preserved p ctx d low nonempty component
          valid normalized children stepped
      have left := ih children.left children.leftSmaller preserved.1 leftRoot
      have right := ih children.right children.rightSmaller preserved.2.1 rightRoot
      have leftPositive := weight_positive ctx.original ctx.curve children.left preserved.1
      have rightPositive := weight_positive ctx.original ctx.curve children.right preserved.2.1
      have conserved := preserved.2.2
      rw [attempts,stepped]
      dsimp only
      omega

theorem initial_checked_attempts_le_four_degree (p d : Nat) [Fact (Nat.Prime p)]
    {E : Type} [Field E] [IsAlgClosed E] (ctx : Context p E)
    (low : List (ZMod p)) (nonempty : low ≠ [])
    (monic : ctx.original.Monic) (positive : 0 < ctx.original.natDegree) :
    attempts ctx.curve (checkedAttempt p d ctx low nonempty) ⟨ctx.original,none⟩ ≤
      4*ctx.original.natDegree-1 := by
  have valid := initial_valid ctx.original ctx.curve monic positive
  have normalized : RootNormalized (⟨ctx.original,none⟩ : RuntimeComponent (ZMod p)) := by
    intro root selected
    cases selected
  have bound := checked_attempts_le_twice_weight p d ctx low nonempty ⟨ctx.original,none⟩ valid normalized
  simpa only [weight,Option.isNone_none,↓reduceIte,show 2*(ctx.original.natDegree*2)=4*ctx.original.natDegree by omega]
    using bound

end Cryptopals.SEACheckedRetryBudget59
