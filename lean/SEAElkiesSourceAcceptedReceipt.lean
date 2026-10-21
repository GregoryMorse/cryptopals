import SEAElkiesSourceReturnReceipt

set_option autoImplicit false

/-! Compose the ordered leaf-run receipt with the recursive host's
successful-leaf ancestry. -/
namespace Cryptopals.SEAElkiesSourceReturnReceipt

open SchoofSplitTermination SEAElkiesHostMatchLoop

/-- The recursive host's accepted residue has a real dividing leaf, and
its ordered run itself supplies the one-match source return receipt. -/
theorem accepted_retry_count {F : Type*} [Field F]
    (f : Polynomial F) (d : Nat)
    (order : ∀ component : RuntimeComponent F,
      Except (RuntimeSplit f component) Bool)
    (prepare : ∀ component : RuntimeComponent F,
      Except (RuntimeSplit f component) Unit)
    (kernel : ∀ component : RuntimeComponent F,
      Fin d → Except (RuntimeSplit f component) Bool)
    (compare : ∀ component : RuntimeComponent F,
      Fin d × Bool → Except (RuntimeSplit f component) Bool)
    (advance : ∀ component : RuntimeComponent F,
      Fin d → Except (RuntimeSplit f component) Unit)
    (component : RuntimeComponent F) (residue : Nat)
    (accepted : SEAElkiesHostRetryReturn.sourceRetryTrace f
      (SEAElkiesSourceControlFlow.attempt f d order prepare kernel compare advance)
        component = some residue) :
    ∃ leaf : RuntimeComponent F,
      sourceCountResult d
        (fun pair => observedBool (compare leaf pair)) = some residue ∧
        leaf.modulus ∣ component.modulus := by
  obtain ⟨leaf, leafRun, divides⟩ :=
    SEAElkiesSourceControlFlow.accepted_leaf
      f d order prepare kernel compare advance component residue accepted
  exact ⟨leaf, run_success_count d (order leaf) (prepare leaf)
    (kernel leaf) (compare leaf) (advance leaf) residue leafRun, divides⟩

end Cryptopals.SEAElkiesSourceReturnReceipt
