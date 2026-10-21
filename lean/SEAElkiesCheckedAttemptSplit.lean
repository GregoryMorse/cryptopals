import SEAElkiesTotalCallbacks

set_option autoImplicit false

/-! The whole source-ordered leaf attempt preserves validity and
normalized roots at every split, without a callback premise. -/
namespace Cryptopals.SEAElkiesCheckedAttemptSplit

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesReachedTrajectory SEAElkiesSourceControlFlow
open SEAElkiesPureGuards SEAElkiesTotalCallbacks
open SEAElkiesInstantiatedCallbacks
open SEAElkiesCheckedAttemptInvariant

theorem attempt_split_preserved (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K) (d : Nat)
    (kernelLow : List (ZMod p)) (nonempty : kernelLow ≠ [])
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component)
    (children : RuntimeSplit ctx.curve component)
    (returned : attempt ctx.curve d (orderCall ctx.curve)
      (prepare ctx.curve)
      (fun child index => kernelCall p ctx.curve child ctx.a
        kernelLow nonempty index.val)
      (fun child candidate => compare p ctx child candidate)
      (fun child index => advance p ctx child index.val)
      component = .split children) :
    SchoofIntegerSplitInvariant.Preserved ctx.original ctx.curve children ∧
      RootNormalized children.left ∧ RootNormalized children.right := by
  apply attempt_split_invariant ctx.curve d
    (orderCall ctx.curve) (prepare ctx.curve)
    (fun child index => kernelCall p ctx.curve child ctx.a
      kernelLow nonempty index.val)
    (fun child candidate => compare p ctx child candidate)
    (fun child index => advance p ctx child index.val)
    component
    (fun found =>
      SchoofIntegerSplitInvariant.Preserved ctx.original ctx.curve found ∧
      RootNormalized found.left ∧ RootNormalized found.right)
    ?_ ?_ ?_ ?_ ?_ children returned
  · intro found call
    exact False.elim (orderCall_no_split ctx.curve component found call)
  · intro found call
    exact False.elim (prepare_no_split ctx.curve component found call)
  · intro index found call
    exact False.elim (kernelCall_no_split p ctx.curve component ctx.a
      kernelLow nonempty index.val found call)
  · intro pair found call
    exact compare_split_invariant p ctx component valid normalized
      pair found call
  · intro index found call
    exact advance_split_invariant p ctx component valid normalized
      index.val found call

end Cryptopals.SEAElkiesCheckedAttemptSplit
