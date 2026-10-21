import SEAElkiesSourceControlFlow

set_option autoImplicit false

/-! The point-advance operation can request a split only when another
scalar remains in the host's signed scan. -/
namespace Cryptopals.SEAElkiesSourceControlFlow

theorem scan_advance_split (d : Nat) {S : Type*} (children : S)
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (index next : Fin d) (rest : List (Fin d)) (acc : List Nat)
    (passed : kernel index = .ok true)
    (positiveHit negativeHit : Bool)
    (positive : compare (index, true) = .ok positiveHit)
    (negative : compare (index, false) = .ok negativeHit)
    (raised : advance index = .error children) :
    scan d kernel compare advance (index :: next :: rest) acc =
      .error children := by
  rw [scan, passed, positive, negative, raised]
  rfl

end Cryptopals.SEAElkiesSourceControlFlow
