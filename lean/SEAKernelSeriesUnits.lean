import SEAKernelSeriesPrograms
import SEACoefficientDenominators

set_option autoImplicit false
set_option Elab.async false

/-! Exact inverse domains of the kernel logarithm and exponential arrays.
The necessity statements concern actual integer-row returns and do not
cancel a zero numerator across a rejected division. -/
namespace Cryptopals.SEAKernelSeriesUnits

def LogUnits (p degree : Nat) : Prop :=
  ∀ k, 1 ≤ k → k < degree → (((2*k+1)*(2*k+2) : Nat) : ZMod p)≠0

def ExpUnits (p degree : Nat) : Prop :=
  ∀ n, 1 ≤ n → n ≤ degree → (n : ZMod p)≠0

theorem log_units_of_characteristic (p degree : Nat) [Fact (Nat.Prime p)] (bound : 2*degree<p) :
    LogUnits p degree := by
  intro k positive within
  rw [Nat.cast_mul]
  exact mul_ne_zero
    (SEACoefficientDenominators.small_nat_is_unit p (2*k+1) (by omega) (by omega))
    (SEACoefficientDenominators.small_nat_is_unit p (2*k+2) (by omega) (by omega))

theorem log_units_force_characteristic (p degree : Nat) [Fact (Nat.Prime p)] (large : 2<p)
    (units : LogUnits p degree) : 2*degree<p := by
  by_contra crossed
  have odd := (Fact.out : Nat.Prime p).eq_two_or_odd.resolve_left (by omega)
  let k := (p-1)/2
  have split : 2*k+1=p := by dsimp only [k]; omega
  have unit := units k (by omega) (by omega)
  have zero : (((2*k+1)*(2*k+2) : Nat) : ZMod p)=0 := by rw [Nat.cast_mul,split]; simp
  exact unit zero

theorem log_units_iff (p degree : Nat) [Fact (Nat.Prime p)] (large : 2<p) :
    LogUnits p degree ↔ 2*degree<p :=
  ⟨log_units_force_characteristic p degree large,log_units_of_characteristic p degree⟩

theorem exp_units_of_characteristic (p degree : Nat) (bound : degree<p) : ExpUnits p degree := by
  intro n positive within
  exact SEACoefficientDenominators.small_nat_is_unit p n positive (by omega)

theorem exp_units_force_characteristic (p degree : Nat) (positive : 0<p) (units : ExpUnits p degree) :
    degree<p := by
  by_contra crossed
  have unit := units p positive (by omega)
  exact unit (by simp)

theorem exp_units_iff (p degree : Nat) (positive : 0<p) : ExpUnits p degree ↔ degree<p :=
  ⟨exp_units_force_characteristic p degree positive,exp_units_of_characteristic p degree⟩

attribute [local irreducible] SEACoefficientRowPrograms.compute SEACoefficientRowsWork.exponential

theorem log_returned_unit (csharp : Bool) (p ell k : Nat) [Fact (Nat.Prime p)]
    (source target : Nat → Int) (answer : SEAHeightProgram.Environment)
    (returned : (SEACoefficientRowsWork.logarithm csharp p ell k source target).value=some answer) :
    (((2*k+1)*(2*k+2) : Nat) : ZMod p)≠0 := by
  have unit := SEACoefficientRowCompletion.returned_requires_unit csharp p .logarithm
    (SEACoefficientRowsWork.logFrame ell k source target) answer returned
  simpa [SEACoefficientRowLayout.denominator,SEACoefficientRowsWork.logFrame,SEACoefficientRowsWork.frame] using unit

theorem exp_returned_unit (csharp : Bool) (p n : Nat) [Fact (Nat.Prime p)]
    (logarithm coefficients : Nat → Int) (answer : SEAHeightProgram.Environment)
    (returned : (SEACoefficientRowsWork.exponential csharp p n logarithm coefficients).value=some answer) :
    (n : ZMod p)≠0 := by
  have unit := SEACoefficientRowCompletion.returned_requires_unit csharp p .exponential
    (SEACoefficientRowsWork.expFrame n logarithm coefficients) answer
    ((SEACoefficientRowsWork.exp_value csharp p n logarithm coefficients).symm.trans returned)
  simpa [SEACoefficientRowLayout.denominator,SEACoefficientRowsWork.expFrame,SEACoefficientRowsWork.frame] using unit

end Cryptopals.SEAKernelSeriesUnits
