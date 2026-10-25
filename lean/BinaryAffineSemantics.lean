import BinaryInputPreparation
import BinaryColumnRank
import Mathlib.Algebra.BigOperators.Fin

set_option autoImplicit false

/-! An affine binary equation is exactly a homogeneous augmented equation
whose vector has final coordinate one. This includes zero dimensions and
inconsistent constant equations. -/
namespace Cryptopals.BinaryAffineSemantics

open Cryptopals.GCM64RrefNullspace

def coefficients {rows columns : Nat} (augmented : Fin rows → Fin (columns + 1) → ZMod 2) :
    Fin rows → Fin columns → ZMod 2 := fun row column => augmented row column.castSucc

def rhs {rows columns : Nat} (augmented : Fin rows → Fin (columns + 1) → ZMod 2) :
    Fin rows → ZMod 2 := fun row => augmented row (Fin.last columns)

def augment {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (values : Fin rows → ZMod 2) : Fin rows → Fin (columns + 1) → ZMod 2 :=
  fun row => Fin.snoc (matrix row) (values row)

def lift {columns : Nat} (vector : Fin columns → ZMod 2) : Fin (columns + 1) → ZMod 2 :=
  Fin.snoc vector 1

def Solves {rows columns : Nat} (augmented : Fin rows → Fin (columns + 1) → ZMod 2)
    (vector : Fin columns → ZMod 2) : Prop :=
  rowMap (coefficients augmented) vector = rhs augmented

theorem augment_coefficients {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (values : Fin rows → ZMod 2) : coefficients (augment matrix values) = matrix := by
  funext row column
  dsimp only [coefficients, augment]
  exact Fin.snoc_castSucc (α := fun _ : Fin (columns + 1) => ZMod 2) (values row) (matrix row) column

theorem augment_rhs {rows columns : Nat} (matrix : Fin rows → Fin columns → ZMod 2)
    (values : Fin rows → ZMod 2) : rhs (augment matrix values) = values := by
  funext row
  dsimp only [rhs, augment]
  exact Fin.snoc_last (α := fun _ : Fin (columns + 1) => ZMod 2) (values row) (matrix row)

theorem augment_reconstruct {rows columns : Nat}
    (augmented : Fin rows → Fin (columns + 1) → ZMod 2) :
    augment (coefficients augmented) (rhs augmented) = augmented := by
  funext row column
  refine Fin.lastCases ?_ (fun index => ?_) column
  · exact Fin.snoc_last _ _
  · exact Fin.snoc_castSucc _ _ _

theorem lift_coefficients {columns : Nat} (vector : Fin columns → ZMod 2) (column : Fin columns) :
    lift vector column.castSucc = vector column := Fin.snoc_castSucc _ _ _

theorem lift_last {columns : Nat} (vector : Fin columns → ZMod 2) :
    lift vector (Fin.last columns) = 1 := Fin.snoc_last _ _

theorem binary_add_zero_iff (left right : ZMod 2) : left + right = 0 ↔ left = right := by
  constructor
  · intro zero
    calc
      left = (left + right) + right := by rw [add_assoc, CharTwo.add_self_eq_zero, add_zero]
      _ = right := by rw [zero, zero_add]
  · intro same
    rw [same, CharTwo.add_self_eq_zero]

theorem augmented_dot {columns : Nat} (row : Fin (columns + 1) → ZMod 2)
    (vector : Fin columns → ZMod 2) :
    dot row (lift vector) = dot (fun column => row column.castSucc) vector + row (Fin.last columns) := by
  simp only [dot, Fin.sum_univ_castSucc, lift_coefficients, lift_last, mul_one]

theorem solves_iff_kernel {rows columns : Nat}
    (augmented : Fin rows → Fin (columns + 1) → ZMod 2) (vector : Fin columns → ZMod 2) :
    Solves augmented vector ↔ lift vector ∈ LinearMap.ker (rowMap augmented) := by
  change rowMap (coefficients augmented) vector = rhs augmented ↔ rowMap augmented (lift vector) = 0
  rw [funext_iff, rowMap_zero_iff]
  apply forall_congr'
  intro row
  exact (binary_add_zero_iff _ _).symm.trans
    (by rw [augmented_dot]; rfl)

theorem equal_kernel_same_solutions {leftRows rightRows columns : Nat}
    (left : Fin leftRows → Fin (columns + 1) → ZMod 2)
    (right : Fin rightRows → Fin (columns + 1) → ZMod 2)
    (same : LinearMap.ker (rowMap left) = LinearMap.ker (rowMap right))
    (vector : Fin columns → ZMod 2) : Solves left vector ↔ Solves right vector := by
  rw [solves_iff_kernel, solves_iff_kernel, same]

theorem operation_same_solutions {rows columns : Nat}
    (augmented : Fin rows → Fin (columns + 1) → ZMod 2)
    (operation : RowOperation rows) (vector : Fin columns → ZMod 2) :
    Solves (applyOperation augmented operation) vector ↔ Solves augmented vector := by
  apply equal_kernel_same_solutions
  exact applyOperations_preserves_kernel augmented [operation]

theorem operations_same_solutions {rows columns : Nat}
    (augmented : Fin rows → Fin (columns + 1) → ZMod 2)
    (operations : List (RowOperation rows)) (vector : Fin columns → ZMod 2) :
    Solves (applyOperations augmented operations) vector ↔ Solves augmented vector := by
  apply equal_kernel_same_solutions
  exact applyOperations_preserves_kernel augmented operations

theorem same_rhs_operations {rows columns : Nat}
    (augmented : Fin rows → Fin (columns + 1) → ZMod 2)
    (operations : List (RowOperation rows)) :
    rhs (applyOperations augmented operations) =
      fun row => (applyOperations (fun (row : Fin rows) (_ : Fin 1) => rhs augmented row) operations) row 0 := by
  have select := Cryptopals.BinaryColumnRank.select_operations augmented
    (fun _ : Fin 1 => Fin.last columns) operations
  exact congrArg (fun matrix => fun row => matrix row 0) select

theorem zero_extension_kernel {rows columns : Nat}
    (augmented : Fin rows → Fin (columns + 1) → ZMod 2) (vector : Fin columns → ZMod 2) :
    vector ∈ LinearMap.ker (rowMap (coefficients augmented)) ↔
      (Fin.snoc vector 0 : Fin (columns + 1) → ZMod 2) ∈ LinearMap.ker (rowMap augmented) := by
  change rowMap (coefficients augmented) vector = 0 ↔
    rowMap augmented (Fin.snoc vector 0) = 0
  rw [rowMap_zero_iff, rowMap_zero_iff]
  apply forall_congr'
  intro row
  simp only [dot, Fin.sum_univ_castSucc, Fin.snoc_castSucc, Fin.snoc_last, mul_zero, add_zero]
  rfl

theorem equal_augmented_kernel_coefficient_kernel {leftRows rightRows columns : Nat}
    (left : Fin leftRows → Fin (columns + 1) → ZMod 2)
    (right : Fin rightRows → Fin (columns + 1) → ZMod 2)
    (same : LinearMap.ker (rowMap left) = LinearMap.ker (rowMap right)) :
    LinearMap.ker (rowMap (coefficients left)) = LinearMap.ker (rowMap (coefficients right)) := by
  ext vector
  rw [zero_extension_kernel, zero_extension_kernel, same]

end Cryptopals.BinaryAffineSemantics
