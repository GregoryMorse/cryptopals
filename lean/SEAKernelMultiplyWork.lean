import SEAKernelDenseProduct
import SEAKernelNormalizeWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete modular retained-power multiplication, with separate literal
zero-skipping/full dot programs and a checked normalization pass. Every
unreduced accumulator is bounded from the original operand heights and
precision. The retained-power caller proves both input lengths equal that
precision, so its C# full columns have no padded default-zero operands. -/
namespace Cryptopals.SEAKernelMultiplyWork

structure Report where
  values : List Int
  work : Nat

def compute (csharp : Bool) (p : Nat) (left right : List Int) (precision : Nat) : Report :=
  let made := SEAKernelDenseProduct.raw csharp left right precision
  let reduced := SEAKernelNormalizeWork.reduce csharp p made.values
  ⟨reduced.values,made.work+reduced.work+4⟩

def budget (p leftBits rightBits precision : Nat) : Nat :=
  SEAKernelDenseProduct.budget leftBits rightBits precision+
    SEAKernelNormalizeWork.budget p (SEASeriesMultiplyWork.width leftBits rightBits precision) precision+4

theorem result_length (csharp : Bool) (p : Nat) (left right : List Int) (precision : Nat) :
    (compute csharp p left right precision).values.length=precision := by
  exact (SEAKernelNormalizeWork.result_length csharp p _).trans (SEAKernelDenseProduct.raw_length csharp left right precision)

theorem result_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (left right : List Int) (precision : Nat) :
    SEAKernelNormalizeWork.Canonical p (compute csharp p left right precision).values :=
  SEAKernelNormalizeWork.result_canonical csharp p positive _

theorem result_bits (csharp : Bool) (p : Nat) (positive : 0<p) (left right : List Int) (precision : Nat) :
    SEASeriesReductionWork.Bounded (compute csharp p left right precision).values p.size :=
  SEAKernelNormalizeWork.canonical_bits p _ (result_canonical csharp p positive left right precision)

theorem complete_cost (csharp : Bool) (p leftBits rightBits : Nat) (positive : 0<p)
    (left right : List Int) (precision : Nat)
    (hl : SEASeriesReductionWork.Bounded left leftBits) (hr : SEASeriesReductionWork.Bounded right rightBits) :
    (compute csharp p left right precision).work ≤ budget p leftBits rightBits precision := by
  have made := SEAKernelDenseProduct.raw_cost csharp left right leftBits rightBits precision hl hr
  have reduced := SEAKernelNormalizeWork.complete_cost csharp p _ positive _
    (SEAKernelDenseProduct.raw_bounds csharp left right leftBits rightBits precision hl hr)
  rw [SEAKernelDenseProduct.raw_length] at reduced
  exact Nat.add_le_add_right (Nat.add_le_add made reduced) 4

theorem result_coefficient (csharp : Bool) (p : Nat) (positive : 0<p) (left right : List Int)
    (precision n : Nat) (within : n<precision) :
    ((compute csharp p left right precision).values.getD n 0 : ZMod p)=
      SEAEtaPhase.convolutionCoefficient (fun i => (left.getD i 0 : ZMod p)) (fun i => (right.getD i 0 : ZMod p)) n := by
  change ((SEAKernelNormalizeWork.reduce csharp p (SEAKernelDenseProduct.raw csharp left right precision).values).values.getD n 0 : ZMod p)=_
  rw [SEAKernelNormalizeWork.result_field csharp p positive _ n
    (by rw [SEAKernelDenseProduct.raw_length]; exact within),SEAKernelDenseProduct.raw_coefficient csharp left right precision n within]
  simp only [SEAEtaPhase.convolutionCoefficient,Int.cast_sum,Int.cast_mul]

theorem host_values_agree (p : Nat) (positive : 0<p) (left right : List Int) (precision : Nat) :
    (compute false p left right precision).values=(compute true p left right precision).values := by
  change (SEAKernelNormalizeWork.reduce false p (SEAKernelDenseProduct.raw false left right precision).values).values=_
  rw [SEAKernelDenseProduct.host_raw_values_agree,SEAKernelNormalizeWork.host_values_agree p positive]
  rfl

end Cryptopals.SEAKernelMultiplyWork
