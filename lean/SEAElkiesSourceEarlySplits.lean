import SEAElkiesSourceControlFlow

set_option autoImplicit false

/-! Short-circuit receipts for the order, preparation, kernel, and both
signed comparisons in the Python/C# leaf scan. These are isolated from
the executable core to keep the direct Lean memory bound at 2 GiB. -/
namespace Cryptopals.SEAElkiesSourceControlFlow

theorem run_order_split (d : Nat) {S : Type*} (children : S)
    (prepare : Except S Unit)
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit) :
    run d (.error children) prepare kernel compare advance =
      .error children := by
  rfl

theorem run_order_reject (d : Nat) {S : Type*}
    (prepare : Except S Unit)
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit) :
    run d (.ok false) prepare kernel compare advance =
      .ok none := by
  rfl

theorem run_prepare_split (d : Nat) {S : Type*} (children : S)
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit) :
    run d (.ok true) (.error children) kernel compare advance =
      .error children := by
  rfl

theorem scan_kernel_split (d : Nat) {S : Type*} (children : S)
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (index : Fin d) (rest : List (Fin d)) (acc : List Nat)
    (raised : kernel index = .error children) :
    scan d kernel compare advance (index :: rest) acc =
      .error children := by
  rw [scan, raised]
  rfl

theorem scan_kernel_reject (d : Nat) {S : Type*}
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (index : Fin d) (rest : List (Fin d)) (acc : List Nat)
    (failed : kernel index = .ok false) :
    scan d kernel compare advance (index :: rest) acc =
      .ok none := by
  rw [scan, failed]
  rfl

theorem scan_positive_split (d : Nat) {S : Type*} (children : S)
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (index : Fin d) (rest : List (Fin d)) (acc : List Nat)
    (passed : kernel index = .ok true)
    (raised : compare (index, true) = .error children) :
    scan d kernel compare advance (index :: rest) acc =
      .error children := by
  rw [scan, passed, raised]
  rfl

theorem scan_negative_split (d : Nat) {S : Type*} (children : S)
    (kernel : Fin d → Except S Bool)
    (compare : Fin d × Bool → Except S Bool)
    (advance : Fin d → Except S Unit)
    (index : Fin d) (rest : List (Fin d)) (acc : List Nat)
    (passed : kernel index = .ok true)
    (positiveHit : Bool)
    (positive : compare (index, true) = .ok positiveHit)
    (raised : compare (index, false) = .error children) :
    scan d kernel compare advance (index :: rest) acc =
      .error children := by
  rw [scan, passed, positive, raised]
  rfl

end Cryptopals.SEAElkiesSourceControlFlow
