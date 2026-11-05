import SEAAtkinDegreePrices
import SEAKernelDerivativeWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete reached derivative/squarefreeness prefix, before creating
any quotient/Frobenius cache. The derivative and gcd domains are derived
from the original monic shape, not from an accepted result. -/
namespace Cryptopals.SEAAtkinDegreeSquarefreeWork

open SchoofIntBridge SEAAtkinDegreeInput SEAAtkinDegreePrices

structure Report where
  value : List Int
  passed : Bool
  cost : Nat

noncomputable def compute (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input) : Report :=
  let derivative := SEAKernelDerivativeWork.compute host p input.cells
  let checked := SEAElkiesFixedGcdWork.compute host p input.cells derivative.values
    (normalized p ell input shape) (SEAKernelDerivativeWork.result_canonical host p (Fact.out : Nat.Prime p).pos input.cells)
  ⟨checked.value,decide (checked.value.length=1),derivative.work+checked.work+SchoofSchoolbookWork.charge checked.value.length 1+6⟩

def budget (p ell : Nat) : Nat := SEAKernelDerivativeWork.budget p p.size (ell+2)+
  SEAElkiesFixedGcdWork.budget p (ell+2)+natUnit (ell+1)+6

attribute [local irreducible] SEAKernelDerivativeWork.compute SEAKernelDerivativeWork.budget
attribute [local irreducible] SEAElkiesFixedGcdWork.compute SEAElkiesFixedGcdWork.budget

theorem value_exact (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input) :
    (compute host p ell input shape).value=sourceMonicGcd p input.cells (SchoofIntegerCertificate.integerDerivative p input.cells) := by
  change (SEAElkiesFixedGcdWork.compute host p input.cells _ _ _).value=_
  rw [SEAElkiesFixedGcdWork.value_exact,SEAKernelDerivativeWork.result_exact host p (Fact.out : Nat.Prime p).pos]

theorem passed_iff (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input) :
    (compute host p ell input shape).passed=true ↔
      (sourceMonicGcd p input.cells (SchoofIntegerCertificate.integerDerivative p input.cells)).length=1 := by
  change decide ((compute host p ell input shape).value.length=1)=true ↔ _
  rw [decide_eq_true_eq,value_exact]

theorem output_length (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input) :
    (compute host p ell input shape).value.length≤ell+2 := by
  have right := SEAKernelDerivativeWork.result_width host p input.cells
  exact SEAElkiesFixedGcdWork.output_length host p (ell+2) input.cells _ _ _ (by rw [shape.1]) (by rw [shape.1] at right; omega)

theorem complete_cost (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input) :
    (compute host p ell input shape).cost≤budget p ell := by
  have derivative := SEAKernelDerivativeWork.complete_cost host p p.size (Fact.out : Nat.Prime p).pos input.cells (coefficient_bits p input)
  rw [shape.1] at derivative
  have right := SEAKernelDerivativeWork.result_width host p input.cells
  have checked := SEAElkiesFixedGcdWork.complete_cost host p (ell+2) (by omega) input.cells _
    (normalized p ell input shape) (SEAKernelDerivativeWork.result_canonical host p (Fact.out : Nat.Prime p).pos input.cells)
    (by rw [shape.1]) (by rw [shape.1] at right; omega)
  have test : SchoofSchoolbookWork.charge (compute host p ell input shape).value.length (1 : Int)≤natUnit (ell+1) :=
    nat_charge (ell+1) (compute host p ell input shape).value.length 1
    (by have := output_length host p ell input shape; omega) (by omega)
  change _+_+SchoofSchoolbookWork.charge (compute host p ell input shape).value.length 1+6≤_
  unfold budget
  omega

theorem host_passed_agree (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input) :
    (compute false p ell input shape).passed=(compute true p ell input shape).passed := by
  apply Bool.eq_iff_iff.mpr
  rw [passed_iff,passed_iff]

end Cryptopals.SEAAtkinDegreeSquarefreeWork
