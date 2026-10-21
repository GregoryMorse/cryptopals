import SEAElkiesSourceRunVisits

set_option autoImplicit false

/-! A source callback refinement supplies the host comparison-return
receipt automatically on every successful leaf. -/
namespace Cryptopals.SEAElkiesSourceComparisonVisits

open SchoofSplitTermination
open SEAElkiesSourceReturnReceipt

theorem attempt_comparison_return {F : Type*} [Field F]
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
    (hostReturn : ∀ _component : RuntimeComponent F,
      Fin d × Bool → Option Bool)
    (refines : ∀ component candidate hit,
      compare component candidate = .ok hit →
        hostReturn component candidate = some hit)
    (component : RuntimeComponent F) (residue : Nat)
    (returned : SEAElkiesSourceControlFlow.attempt f d
      order prepare kernel compare advance component = .result residue)
    (candidate : Fin d × Bool) :
    hostReturn component candidate =
      some (observedBool (compare component candidate)) := by
  obtain ⟨hit, call⟩ := attempt_result_visits f d
    order prepare kernel compare advance component residue returned candidate
  simpa [observedBool, call] using
    refines component candidate hit call

end Cryptopals.SEAElkiesSourceComparisonVisits
