import SEAElkiesQuotientKernelCheck
import SEAElkiesIncrementalBaseChange
import SEAElkiesCheckedAttemptInvariant

set_option autoImplicit false

/-! Frobenius preparation uses quotient arithmetic without a zero/unit
split, and the kernel guard compares a homogenized Horner result directly
with the literal pair zero. Neither callback asks the component splitter
to classify an element. -/
namespace Cryptopals.SEAElkiesPureGuards

open Polynomial SchoofTorsionRing SchoofSplitTermination
open SEAElkiesQuotientKernelCheck SEAElkiesIncrementalBaseChange
open SEAElkiesCheckedAttemptInvariant SEAElkiesReachedTrajectory
open SEAElkiesLeafTranscript
open SEAElkiesSourceControlFlow SEAElkiesHostRetryReturn

noncomputable def kernelGuard (p : Nat) [Fact (Nat.Prime p)]
    (curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (a : ZMod p) (kernelLow : List (ZMod p))
    (nonempty : kernelLow ≠ []) (steps : Nat) : Bool := by
  classical
  let current := qincrement component.modulus curve a
    (componentBase component) steps
  exact decide ((quotientKernelAt component.modulus curve current.x current.z
    (kernelLow.getLast nonempty) kernelLow.dropLast.reverse).2 =
      SchoofTorsionRing.zero)

theorem kernelGuard_iff_zero (p : Nat) [Fact (Nat.Prime p)]
    (curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (a : ZMod p) (kernelLow : List (ZMod p))
    (nonempty : kernelLow ≠ []) (steps : Nat) :
    kernelGuard p curve component a kernelLow nonempty steps = true ↔
      (quotientKernelAt component.modulus curve
        (qincrement component.modulus curve a
          (componentBase component) steps).x
        (qincrement component.modulus curve a
          (componentBase component) steps).z
        (kernelLow.getLast nonempty) kernelLow.dropLast.reverse).2 =
        SchoofTorsionRing.zero := by
  classical
  simp [kernelGuard]

def prepare {F : Type*} [Field F]
    (curve : Polynomial F) (component : RuntimeComponent F) :
    Except (RuntimeSplit curve component) Unit := .ok ()

/-- The host checks divisibility by the odd division polynomial before
accepting an eigenvalue. That factor certificate already gives every
nonzero kernel point exact prime order, so no separate scalar test is
needed in the leaf scan. -/
def orderCall {F : Type*} [Field F]
    (curve : Polynomial F) (component : RuntimeComponent F) :
    Except (RuntimeSplit curve component) Bool := .ok true

theorem orderCall_no_split {F : Type*} [Field F]
    (curve : Polynomial F) (component : RuntimeComponent F)
    (children : RuntimeSplit curve component) :
    orderCall curve component ≠ .error children := by
  simp [orderCall]

noncomputable def kernelCall (p : Nat) [Fact (Nat.Prime p)]
    (curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (a : ZMod p) (kernelLow : List (ZMod p))
    (nonempty : kernelLow ≠ []) (steps : Nat) :
    Except (RuntimeSplit curve component) Bool :=
  .ok (kernelGuard p curve component a kernelLow nonempty steps)

theorem prepare_no_split {F : Type*} [Field F]
    (curve : Polynomial F) (component : RuntimeComponent F)
    (children : RuntimeSplit curve component) :
    prepare curve component ≠ .error children := by
  simp [prepare]

theorem kernelCall_no_split (p : Nat) [Fact (Nat.Prime p)]
    (curve : Polynomial (ZMod p))
    (component : RuntimeComponent (ZMod p))
    (a : ZMod p) (kernelLow : List (ZMod p))
    (nonempty : kernelLow ≠ []) (steps : Nat)
    (children : RuntimeSplit curve component) :
    kernelCall p curve component a kernelLow nonempty steps ≠
      .error children := by
  simp [kernelCall]

/-- The source-shaped preparation and literal kernel equality cannot
request a component split. Thus only the order, signed comparison, and
point-advance callbacks need split-preservation receipts for retry. -/
theorem accepted_with_pure_guards (p : Nat) [Fact (Nat.Prime p)]
    (original curve : Polynomial (ZMod p)) (d : Nat)
    (a : ZMod p) (kernelLow : List (ZMod p))
    (nonempty : kernelLow ≠ [])
    (order : ∀ component : RuntimeComponent (ZMod p),
      Except (RuntimeSplit curve component) Bool)
    (compare : ∀ component : RuntimeComponent (ZMod p),
      Fin d × Bool → Except (RuntimeSplit curve component) Bool)
    (advance : ∀ component : RuntimeComponent (ZMod p),
      Fin d → Except (RuntimeSplit curve component) Unit)
    (orderPreserved : ∀ component children,
      SchoofComponentInvariant.Valid original curve component →
      RootNormalized component → order component = .error children →
      SchoofIntegerSplitInvariant.Preserved original curve children ∧
      RootNormalized children.left ∧ RootNormalized children.right)
    (comparePreserved : ∀ component pair children,
      SchoofComponentInvariant.Valid original curve component →
      RootNormalized component →
      compare component pair = .error children →
      SchoofIntegerSplitInvariant.Preserved original curve children ∧
      RootNormalized children.left ∧ RootNormalized children.right)
    (advancePreserved : ∀ component index children,
      SchoofComponentInvariant.Valid original curve component →
      RootNormalized component →
      advance component index = .error children →
      SchoofIntegerSplitInvariant.Preserved original curve children ∧
      RootNormalized children.left ∧ RootNormalized children.right)
    (component : RuntimeComponent (ZMod p))
    (valid : SchoofComponentInvariant.Valid original curve component)
    (normalized : RootNormalized component) (residue : Nat)
    (accepted : sourceRetryTrace curve
      (attempt curve d order (prepare curve)
        (fun child index => kernelCall p curve child a kernelLow
          nonempty index.val)
        compare advance) component = some residue) :
    ∃ leaf : RuntimeComponent (ZMod p),
      attempt curve d order (prepare curve)
        (fun child index => kernelCall p curve child a kernelLow
          nonempty index.val)
        compare advance leaf = .result residue ∧
      leaf.modulus ∣ component.modulus ∧
      SchoofComponentInvariant.Valid original curve leaf ∧
      RootNormalized leaf := by
  apply accepted_leaf_valid_normalized original curve d order
    (prepare curve)
    (fun child index => kernelCall p curve child a kernelLow
      nonempty index.val)
    compare advance orderPreserved ?_ ?_ comparePreserved
    advancePreserved component valid normalized residue accepted
  · intro child children _ _ returned
    exact False.elim
      (prepare_no_split curve child children returned)
  · intro child index children _ _ returned
    exact False.elim
      (kernelCall_no_split p curve child a kernelLow nonempty index.val
        children returned)

end Cryptopals.SEAElkiesPureGuards
