import SEAElkiesInstantiatedCallbacks
import SEAElkiesPureGuards

set_option autoImplicit false
set_option maxHeartbeats 800000

/-! Total callback functions for the source retry controller. A valid
normalized component uses the checked source-shaped model; the other
branch only makes the function total. The accepted-run invariant proves
that branch is unreachable from the valid initial component. -/
namespace Cryptopals.SEAElkiesTotalCallbacks

open Polynomial SchoofSplitTermination SchoofComponentInvariant
open SEAElkiesReachedTrajectory SEAElkiesPureGuards
open SEAElkiesInstantiatedCallbacks
open SEAElkiesSourceControlFlow SEAElkiesHostRetryReturn

noncomputable def compare (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K) {d : Nat}
    (component : RuntimeComponent (ZMod p))
    (candidate : Fin d × Bool) :
    Except (RuntimeSplit ctx.curve component) Bool := by
  classical
  exact if ready : Valid ctx.original ctx.curve component ∧
      RootNormalized component then
    localCompare p ctx component ready.1 ready.2 candidate
  else .ok false

noncomputable def advance (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K)
    (component : RuntimeComponent (ZMod p)) (steps : Nat) :
    Except (RuntimeSplit ctx.curve component) Unit := by
  classical
  exact if ready : Valid ctx.original ctx.curve component ∧
      RootNormalized component then
    localAdvance p ctx component ready.1 ready.2 steps
  else .ok ()

theorem compare_on_valid (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K) {d : Nat}
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component)
    (candidate : Fin d × Bool) :
    compare p ctx component candidate =
      localCompare p ctx component valid normalized candidate := by
  classical
  simp [compare, valid, normalized]

theorem advance_on_valid (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component) (steps : Nat) :
    advance p ctx component steps =
      localAdvance p ctx component valid normalized steps := by
  classical
  simp [advance, valid, normalized]

theorem compare_split_invariant (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K) {d : Nat}
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component)
    (candidate : Fin d × Bool)
    (children : RuntimeSplit ctx.curve component)
    (returned : compare p ctx component candidate = .error children) :
    SchoofIntegerSplitInvariant.Preserved ctx.original ctx.curve children ∧
      RootNormalized children.left ∧ RootNormalized children.right := by
  rw [compare_on_valid p ctx component valid normalized candidate] at returned
  exact localCompare_split_invariant p ctx component valid normalized
    candidate children returned

theorem compare_ok_trace (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K) {d : Nat}
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component)
    (candidate : Fin d × Bool) (bit : Bool)
    (returned : compare p ctx component candidate = .ok bit) :
    SEAElkiesSourceSamePointTrace.SameTrace component.modulus ctx.curve
      (SEAElkiesFrobeniusOperand.hostFrobenius ctx.python
        component.modulus ctx.curve p
        (SEAElkiesLeafTranscript.componentBase component))
      (SEAElkiesCandidateOperand.signedRaw
        component.modulus ctx.curve ctx.a
        (SEAElkiesLeafTranscript.componentBase component) candidate)
      bit := by
  rw [compare_on_valid p ctx component valid normalized candidate] at returned
  exact localCompare_ok_trace p ctx component valid normalized
    candidate bit returned

theorem compare_ok_iff_source (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K) {d : Nat}
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component)
    (candidate : Fin d × Bool) (bit : Bool)
    (returned : compare p ctx component candidate = .ok bit) :
    SchoofPairProjective.qsamePointSource component.modulus ctx.curve
      (SEAElkiesFrobeniusOperand.hostFrobenius ctx.python
        component.modulus ctx.curve p
        (SEAElkiesLeafTranscript.componentBase component))
      (SEAElkiesCandidateOperand.signedRaw
        component.modulus ctx.curve ctx.a
        (SEAElkiesLeafTranscript.componentBase component) candidate) ↔
      bit = true :=
  (compare_ok_trace p ctx component valid normalized
    candidate bit returned).result_iff

theorem advance_split_invariant (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component) (steps : Nat)
    (children : RuntimeSplit ctx.curve component)
    (returned : advance p ctx component steps = .error children) :
    SchoofIntegerSplitInvariant.Preserved ctx.original ctx.curve children ∧
      RootNormalized children.left ∧ RootNormalized children.right := by
  rw [advance_on_valid p ctx component valid normalized steps] at returned
  exact localAdvance_split_invariant p ctx component valid normalized
    steps children returned

/-- All source-shaped retry callbacks except point order now carry their
split-preservation receipts from a single cubic certificate on the
original modulus. Consequently an accepted run cannot have reached the
totality fallback of either checked callback. -/
theorem accepted_with_checked_callbacks (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K) (d : Nat)
    (kernelLow : List (ZMod p)) (nonempty : kernelLow ≠ [])
    (order : ∀ component : RuntimeComponent (ZMod p),
      Except (RuntimeSplit ctx.curve component) Bool)
    (orderPreserved : ∀ component children,
      Valid ctx.original ctx.curve component →
      RootNormalized component → order component = .error children →
      SchoofIntegerSplitInvariant.Preserved ctx.original ctx.curve children ∧
      RootNormalized children.left ∧ RootNormalized children.right)
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component) (residue : Nat)
    (accepted : sourceRetryTrace ctx.curve
      (attempt ctx.curve d order (prepare ctx.curve)
        (fun child index => kernelCall p ctx.curve child ctx.a
          kernelLow nonempty index.val)
        (fun child candidate => compare p ctx child candidate)
        (fun child index => advance p ctx child index.val))
      component = some residue) :
    ∃ leaf : RuntimeComponent (ZMod p),
      attempt ctx.curve d order (prepare ctx.curve)
        (fun child index => kernelCall p ctx.curve child ctx.a
          kernelLow nonempty index.val)
        (fun child candidate => compare p ctx child candidate)
        (fun child index => advance p ctx child index.val) leaf =
          .result residue ∧
      leaf.modulus ∣ component.modulus ∧
      Valid ctx.original ctx.curve leaf ∧ RootNormalized leaf := by
  apply accepted_with_pure_guards p ctx.original ctx.curve d ctx.a
    kernelLow nonempty order
    (fun child candidate => compare p ctx child candidate)
    (fun child index => advance p ctx child index.val)
    orderPreserved ?_ ?_ component valid normalized residue accepted
  · intro child candidate children childValid childNormalized returned
    exact compare_split_invariant p ctx child childValid childNormalized
      candidate children returned
  · intro child index children childValid childNormalized returned
    exact advance_split_invariant p ctx child childValid childNormalized
      index.val children returned

/-- After the host's redundant scalar order check is removed, all five
ordered callback sites have split-preservation proofs. The division-factor
certificate is checked separately at the acceptance boundary. -/
theorem accepted_with_all_checked_callbacks (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] [IsAlgClosed K]
    (ctx : Context p K) (d : Nat)
    (kernelLow : List (ZMod p)) (nonempty : kernelLow ≠ [])
    (component : RuntimeComponent (ZMod p))
    (valid : Valid ctx.original ctx.curve component)
    (normalized : RootNormalized component) (residue : Nat)
    (accepted : sourceRetryTrace ctx.curve
      (attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
        (fun child index => kernelCall p ctx.curve child ctx.a
          kernelLow nonempty index.val)
        (fun child candidate => compare p ctx child candidate)
        (fun child index => advance p ctx child index.val))
      component = some residue) :
    ∃ leaf : RuntimeComponent (ZMod p),
      attempt ctx.curve d (orderCall ctx.curve) (prepare ctx.curve)
        (fun child index => kernelCall p ctx.curve child ctx.a
          kernelLow nonempty index.val)
        (fun child candidate => compare p ctx child candidate)
        (fun child index => advance p ctx child index.val) leaf =
          .result residue ∧
      leaf.modulus ∣ component.modulus ∧
      Valid ctx.original ctx.curve leaf ∧ RootNormalized leaf := by
  apply accepted_with_checked_callbacks p ctx d kernelLow nonempty
    (orderCall ctx.curve) ?_ component valid normalized residue accepted
  intro child children _ _ returned
  exact False.elim (orderCall_no_split ctx.curve child children returned)

end Cryptopals.SEAElkiesTotalCallbacks
