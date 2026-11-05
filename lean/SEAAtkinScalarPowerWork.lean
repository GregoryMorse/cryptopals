import SEAAtkinMatrixGuardWork
import SEAAtkinMatrixPowerWork

set_option autoImplicit false
set_option Elab.async false

/-! One actual companion-power/scalar test, including the host's
short-circuit comparisons after the complete skipped-square loop. -/
namespace Cryptopals.SEAAtkinScalarPowerWork

open SEAAtkinMatrixWork

structure Report where
  value : Bool
  work : Nat

def compute (csharp : Bool) (p : Nat) (base : Value) (exponent : Nat) : Report :=
  let powered := SEAAtkinMatrixPowerWork.compute csharp p base exponent
  ⟨SEAAtkinMatrixGuardWork.scalarValue csharp powered.value,
   powered.cost+SEAAtkinMatrixGuardWork.scalarCost csharp powered.value+2⟩

def budget (p inputBits exponentBits : Nat) : Nat :=
  SEAAtkinMatrixPowerWork.budget p inputBits exponentBits+SEAAtkinMatrixGuardWork.scalarBudget p.size+2

theorem complete_cost (csharp : Bool) (p inputBits exponentBits exponent : Nat) (large : 1<p)
    (base : Value) (bounded : Bounded inputBits base) (within : exponent.size≤exponentBits) :
    (compute csharp p base exponent).work≤budget p inputBits exponentBits := by
  have power := SEAAtkinMatrixPowerWork.complete_cost csharp p inputBits exponentBits exponent (by omega) base bounded within
  have scalar := SEAAtkinMatrixGuardWork.scalar_complete_cost csharp p.size _
    (SEAAtkinMatrixPowerWork.result_bits csharp p exponent large base)
  exact Nat.add_le_add_right (Nat.add_le_add power scalar) 2

theorem zero_is_scalar (csharp : Bool) (p : Nat) (base : Value) :
    (compute csharp p base 0).value=true := by
  unfold compute
  dsimp only
  rw [SEAAtkinMatrixPowerWork.zero_exact]
  change SEAAtkinMatrixGuardWork.scalarValue csharp SEAAtkinMatrixPowerWork.identity=true
  apply (SEAAtkinMatrixGuardWork.scalar_iff csharp _).mpr
  norm_num [SEAAtkinMatrixPowerWork.identity]

theorem original_input_cost (csharp : Bool) (p exponent : Nat) (large : 1<p) (base : Value) :
    (compute csharp p base exponent).work≤budget p (SEAAtkinMatrixPowerWork.inputBits base) exponent.size :=
  complete_cost csharp p _ exponent.size exponent large base (SEAAtkinMatrixPowerWork.input_bounded base) (Nat.le_refl _)

end Cryptopals.SEAAtkinScalarPowerWork
