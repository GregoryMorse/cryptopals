import SEAKernelPowerPrograms

set_option autoImplicit false
set_option Elab.async false

/-! Product counts in the complete retained table. For the source caller
both operands always have the fixed precision; all C# triangular columns
are therefore literal visits, not padded terms. Python's zero skips can
only lower its number of products. Copies of table references add no field
multiplications and are priced separately in the work program. -/
namespace Cryptopals.SEAKernelPowerVisits

open SEAKernelPowerPrograms

def products (csharp : Bool) (p degree : Nat) (base : List Int) : Nat → Nat
  | 0 => 0
  | count+1 => products csharp p degree base count+
      SEAKernelDenseProduct.products csharp (run csharp p degree base count).state.current base (degree+1)

theorem csharp_products_exact (p degree : Nat) (base : List Int) (count : Nat) :
    2*products true p degree base count=count*(degree+1)*(degree+2) := by
  induction count with
  | zero => simp [products]
  | succ count ih =>
    rw [products,Nat.mul_add,ih,SEAKernelDenseProduct.csharp_total_products]
    ring

theorem python_products_bound (p degree : Nat) (base : List Int) (count : Nat) :
    2*products false p degree base count ≤ count*(degree+1)*(degree+2) := by
  induction count with
  | zero => simp [products]
  | succ count ih =>
    have localBound := Nat.mul_le_mul_left 2
      (SEAKernelDenseProduct.python_total_products_bound (run false p degree base count).state.current base (degree+1))
    rw [SEAKernelDenseProduct.csharp_total_products] at localBound
    rw [products,Nat.mul_add]
    calc
      _ ≤ count*(degree+1)*(degree+2)+(degree+1)*(degree+2) := Nat.add_le_add ih localBound
      _ = (count+1)*(degree+1)*(degree+2) := by ring

theorem source_operand_lengths (csharp : Bool) (p degree : Nat) (base : List Int)
    (baseLength : base.length=degree+1) (count : Nat) :
    (run csharp p degree base count).state.current.length=degree+1 ∧ base.length=degree+1 :=
  ⟨current_length csharp p degree base count,baseLength⟩

theorem source_pair_indices (csharp : Bool) (p degree : Nat) (base : List Int)
    (baseLength : base.length=degree+1) (count i j : Nat) :
    (i<min (run csharp p degree base count).state.current.length (degree+1) ∧
      j<min base.length (degree+1-i)) ↔ i+j<degree+1 :=
  SEAKernelDenseProduct.fixed_precision_pairs _ _ _ i j (current_length csharp p degree base count) baseLength

theorem complete_csharp_products (p degree : Nat) (base : List Int) :
    2*products true p degree base degree=degree*(degree+1)*(degree+2) := csharp_products_exact p degree base degree

end Cryptopals.SEAKernelPowerVisits
