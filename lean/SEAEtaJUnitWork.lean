import SEAEtaEulerWork
import SEAEtaE4Work
import SEASeriesUnitConstants

set_option autoImplicit false

/-! Whole normalized j-unit construction in the source order: E4 seed,
Euler seed and 24th power, E4 cube, guarded inverse and final product.
Raw constant-one guards and every coefficient height are derived. -/
namespace Cryptopals.SEAEtaJUnitWork

open SEASeriesReductionWork SEASeriesPowerSchedule SEASeriesUnitConstants

def eta24 (context : Context) (precision : Nat) : SEASeriesPowerWork.Report :=
  SEASeriesPowerWork.compute context (SEAEtaEulerWork.compute precision).values precision 24

def cube (context : Context) (precision : Nat) : SEASeriesPowerWork.Report :=
  SEASeriesPowerWork.compute context (SEAEtaE4Work.compute context.csharp precision).values precision 3

def inverse (context : Context) (precision : Nat) : List Int := inverseData context (eta24 context precision).values precision

def product (context : Context) (precision : Nat) : SEASeriesMultiplyWork.Report :=
  SEASeriesMultiplyWork.multiply context (cube context precision).values (inverse context precision) precision

def etaBits (context : Context) (precision : Nat) : Nat := height context precision (seedHeight context 1) (24 : Nat).size
def cubeBits (context : Context) (precision : Nat) : Nat :=
  height context precision (seedHeight context (SEAEtaE4Values.cap precision).size) (3 : Nat).size
def inverseBits (context : Context) (precision : Nat) : Nat := SEASeriesInverseState.filledBits context precision (etaBits context precision)
def outputBits (context : Context) (precision : Nat) : Nat :=
  SEASeriesReductionWork.outputBits context (SEASeriesMultiplyWork.width (cubeBits context precision) (inverseBits context precision) precision)

structure Report where
  values : List Int
  work : Nat

def compute (context : Context) (precision : Nat) : Report :=
  let e4 := SEAEtaE4Work.compute context.csharp precision
  let eta := SEAEtaEulerWork.compute precision
  let powered := eta24 context precision
  let cubed := cube context precision
  let inverted := SEASeriesInverseWork.compute context powered.values precision
  let final := product context precision
  ⟨final.values,e4.work+eta.work+powered.work+cubed.work+inverted.work+final.work+7⟩

def budget (context : Context) (precision : Nat) : Nat :=
  SEAEtaE4Work.budget precision+SEAEtaEulerWork.budget precision+
    SEASeriesPowerWork.entryBudget context precision 24 1+
    SEASeriesPowerWork.entryBudget context precision 3 (SEAEtaE4Values.cap precision).size+
    SEASeriesInverseWork.budget context (etaBits context precision) precision+
    SEASeriesMultiplyWork.budget context (cubeBits context precision) (inverseBits context precision) precision+7

theorem eta24_bounds (context : Context) (precision : Nat) : Bounded (eta24 context precision).values (etaBits context precision) :=
  SEASeriesPowerWork.output_bounds context _ precision 24 1 (SEAEtaEulerWork.output_bits precision)

theorem eta24_length (context : Context) (precision : Nat) (positive : 0 < precision) :
    (eta24 context precision).values.length=precision := SEASeriesPowerWork.output_length context _ precision 24 positive

theorem eta24_one (context : Context) (precision : Nat) (positive : 0 < precision) :
    (eta24 context precision).values.getD 0 0=1 :=
  power_one context _ precision 24 positive (SEAEtaEulerWork.constant_one precision positive)

theorem cube_bounds (context : Context) (precision : Nat) : Bounded (cube context precision).values (cubeBits context precision) :=
  SEASeriesPowerWork.output_bounds context _ precision 3 (SEAEtaE4Values.cap precision).size
    (SEAEtaE4Work.output_bounds context.csharp precision)

theorem cube_length (context : Context) (precision : Nat) (positive : 0 < precision) :
    (cube context precision).values.length=precision := SEASeriesPowerWork.output_length context _ precision 3 positive

theorem cube_one (context : Context) (precision : Nat) (positive : 0 < precision) :
    (cube context precision).values.getD 0 0=1 :=
  power_one context _ precision 3 positive (SEAEtaE4Work.constant_one context.csharp precision positive)

theorem inverse_accepted (context : Context) (precision : Nat) (positive : 0 < precision) :
    (SEASeriesInverseWork.compute context (eta24 context precision).values precision).values=some (inverse context precision) :=
  SEASeriesUnitConstants.inverse_accepted context _ precision (eta24_one context precision positive)

theorem inverse_bounds (context : Context) (precision : Nat) (positive : 0 < precision) :
    Bounded (inverse context precision) (inverseBits context precision) :=
  SEASeriesUnitConstants.inverse_bounds context _ precision (etaBits context precision) positive
    (eta24_one context precision positive) (eta24_bounds context precision)

theorem inverse_length (context : Context) (precision : Nat) (positive : 0 < precision) :
    (inverse context precision).length=precision :=
  SEASeriesUnitConstants.inverse_length context _ precision positive (eta24_one context precision positive)

theorem inverse_one (context : Context) (precision : Nat) : (inverse context precision).getD 0 0=1 :=
  SEASeriesUnitConstants.inverse_one context _ precision

theorem output_length (context : Context) (precision : Nat) : (compute context precision).values.length=precision :=
  SEASeriesMultiplyWork.result_length context _ _ precision

theorem output_bounds (context : Context) (precision : Nat) (positive : 0 < precision) :
    Bounded (compute context precision).values (outputBits context precision) :=
  SEASeriesMultiplyWork.result_bounds context _ _ (cubeBits context precision) (inverseBits context precision) precision
    (cube_bounds context precision) (inverse_bounds context precision positive)

theorem output_one (context : Context) (precision : Nat) (positive : 0 < precision) :
    (compute context precision).values.getD 0 0=1 :=
  product_one context _ _ precision positive (cube_one context precision positive) (inverse_one context precision)

theorem complete_cost (context : Context) (precision : Nat) (positive : 0 < precision) :
    (compute context precision).work ≤ budget context precision := by
  have e4 := SEAEtaE4Work.complete_cost context.csharp precision positive
  have eta := SEAEtaEulerWork.complete_cost precision positive
  have powered := SEASeriesPowerWork.complete_cost context (SEAEtaEulerWork.compute precision).values precision 24 1
    (SEAEtaEulerWork.output_bits precision)
  have cubed := SEASeriesPowerWork.complete_cost context (SEAEtaE4Work.compute context.csharp precision).values precision 3
    (SEAEtaE4Values.cap precision).size (SEAEtaE4Work.output_bounds context.csharp precision)
  have inverted := SEASeriesInverseWork.complete_cost context (eta24 context precision).values precision
    (etaBits context precision) positive (eta24_bounds context precision)
  have final := SEASeriesMultiplyWork.complete_cost context (cube context precision).values (inverse context precision)
    (cubeBits context precision) (inverseBits context precision) precision (cube_bounds context precision) (inverse_bounds context precision positive)
  dsimp only [compute,budget,eta24,cube,product] at *
  omega

end Cryptopals.SEAEtaJUnitWork
