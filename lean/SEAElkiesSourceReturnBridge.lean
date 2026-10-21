import SEAElkiesSourceReturnReceipt

set_option autoImplicit false

/-! The exact return-receipt premise used by the accepted SEA theorem is
derived from the ordered source attempt, for every successful component. -/
namespace Cryptopals.SEAElkiesSourceReturnReceipt

open SchoofSplitTermination SEAElkiesHostMatchLoop

theorem attempt_return_receipt {F : Type*} [Field F]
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
    (returned : SEAElkiesSourceControlFlow.attempt f d
      order prepare kernel compare advance component = .result residue) :
    sourceCountResult d
      (fun pair => observedBool (compare component pair)) = some residue := by
  exact run_success_count d (order component) (prepare component)
    (kernel component) (compare component) (advance component) residue
    ((SEAElkiesSourceControlFlow.attempt_result_iff f d
      order prepare kernel compare advance component residue).mp returned)

end Cryptopals.SEAElkiesSourceReturnReceipt
