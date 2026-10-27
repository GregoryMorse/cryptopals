import SEAEtaEulerWork
import SEAEtaSubstituteWork
import SEASeriesUnitConstants

set_option autoImplicit false

/-! Actual Euler quotient, powered eta unit and retained reciprocal.
Every inverse guard and reached coefficient height is derived from the
original precision and exponent. Prime characteristic is unnecessary. -/
namespace Cryptopals.SEAEtaQuotientBounds

open SEASeriesReductionWork SEASeriesPowerSchedule SEASeriesUnitConstants

def eta (ell precision : Nat) : List Int := (SEAEtaEulerWork.compute (ell*precision)).values
def substituted (ell precision : Nat) : List Int := SEAEtaSubstituteWork.values (eta ell precision) ell (ell*precision)
def inverse (context : Context) (ell precision : Nat) : List Int := inverseData context (substituted ell precision) (ell*precision)
def quotient (context : Context) (ell precision : Nat) : SEASeriesMultiplyWork.Report :=
  SEASeriesMultiplyWork.multiply context (eta ell precision) (inverse context ell precision) (ell*precision)
def unit (context : Context) (ell s precision : Nat) : SEASeriesPowerWork.Report :=
  SEASeriesPowerWork.compute context (quotient context ell precision).values (ell*precision) (2*s)
def retained (context : Context) (ell s precision : Nat) : List Int := (unit context ell s precision).values.take precision
def reciprocal (context : Context) (ell s precision : Nat) : List Int := inverseData context (retained context ell s precision) precision

def inverseBits (context : Context) (ell precision : Nat) : Nat := SEASeriesInverseState.filledBits context (ell*precision) 1
def quotientBits (context : Context) (ell precision : Nat) : Nat :=
  outputBits context (SEASeriesMultiplyWork.width 1 (inverseBits context ell precision) (ell*precision))
def unitBits (context : Context) (ell s precision : Nat) : Nat :=
  height context (ell*precision) (seedHeight context (quotientBits context ell precision)) (2*s).size
def reciprocalBits (context : Context) (ell s precision : Nat) : Nat :=
  SEASeriesInverseState.filledBits context precision (unitBits context ell s precision)

theorem eta_length (ell precision : Nat) : (eta ell precision).length=ell*precision := SEAEtaEulerWork.output_length _
theorem eta_bounds (ell precision : Nat) : Bounded (eta ell precision) 1 := SEAEtaEulerWork.output_bits _
theorem substituted_length (ell precision : Nat) : (substituted ell precision).length=ell*precision := SEAEtaSubstituteWork.output_length _ _ _
theorem substituted_bounds (ell precision : Nat) : Bounded (substituted ell precision) 1 :=
  SEAEtaSubstituteWork.output_bounds _ _ _ 1 (eta_bounds ell precision)

theorem eta_one (ell precision : Nat) (he : 0<ell) (hp : 0<precision) : (eta ell precision).getD 0 0=1 :=
  SEAEtaEulerWork.constant_one _ (Nat.mul_pos he hp)

theorem substituted_one (ell precision : Nat) (he : 0<ell) (hp : 0<precision) : (substituted ell precision).getD 0 0=1 := by
  rw [substituted,SEAEtaSubstituteWork.constant_preserved _ _ _ (Nat.mul_pos he hp)]
  exact eta_one ell precision he hp

theorem inverse_accepted (context : Context) (ell precision : Nat) (he : 0<ell) (hp : 0<precision) :
    (SEASeriesInverseWork.compute context (substituted ell precision) (ell*precision)).values=some (inverse context ell precision) :=
  SEASeriesUnitConstants.inverse_accepted context _ _ (substituted_one ell precision he hp)

theorem inverse_bounds (context : Context) (ell precision : Nat) (he : 0<ell) (hp : 0<precision) :
    Bounded (inverse context ell precision) (inverseBits context ell precision) :=
  SEASeriesUnitConstants.inverse_bounds context _ _ 1 (Nat.mul_pos he hp)
    (substituted_one ell precision he hp) (substituted_bounds ell precision)

theorem inverse_length (context : Context) (ell precision : Nat) (he : 0<ell) (hp : 0<precision) :
    (inverse context ell precision).length=ell*precision :=
  SEASeriesUnitConstants.inverse_length context _ _ (Nat.mul_pos he hp) (substituted_one ell precision he hp)

theorem inverse_one (context : Context) (ell precision : Nat) : (inverse context ell precision).getD 0 0=1 :=
  SEASeriesUnitConstants.inverse_one context _ _

theorem quotient_bounds (context : Context) (ell precision : Nat) (he : 0<ell) (hp : 0<precision) :
    Bounded (quotient context ell precision).values (quotientBits context ell precision) :=
  SEASeriesMultiplyWork.result_bounds context _ _ 1 _ _ (eta_bounds ell precision) (inverse_bounds context ell precision he hp)

theorem quotient_length (context : Context) (ell precision : Nat) : (quotient context ell precision).values.length=ell*precision :=
  SEASeriesMultiplyWork.result_length context _ _ _

theorem quotient_one (context : Context) (ell precision : Nat) (he : 0<ell) (hp : 0<precision) :
    (quotient context ell precision).values.getD 0 0=1 :=
  SEASeriesUnitConstants.product_one context _ _ _ (Nat.mul_pos he hp) (eta_one ell precision he hp) (inverse_one context ell precision)

theorem unit_bounds (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    Bounded (unit context ell s precision).values (unitBits context ell s precision) :=
  SEASeriesPowerWork.output_bounds context _ _ _ _ (quotient_bounds context ell precision he hp)

theorem unit_length (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    (unit context ell s precision).values.length=ell*precision :=
  SEASeriesPowerWork.output_length context _ _ _ (Nat.mul_pos he hp)

theorem unit_one (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    (unit context ell s precision).values.getD 0 0=1 :=
  SEASeriesUnitConstants.power_one context _ _ _ (Nat.mul_pos he hp) (quotient_one context ell precision he hp)

theorem retained_bounds (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    Bounded (retained context ell s precision) (unitBits context ell s precision) :=
  fun value member => unit_bounds context ell s precision he hp value (List.mem_of_mem_take member)

theorem retained_length (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    (retained context ell s precision).length=precision := by
  rw [retained,List.length_take,unit_length context ell s precision he hp]
  exact Nat.min_eq_left (Nat.le_mul_of_pos_left precision he)

theorem retained_one (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    (retained context ell s precision).getD 0 0=1 := by
  have head := unit_one context ell s precision he hp
  cases precision with
  | zero => omega
  | succ n =>
      cases values : (unit context ell s (n+1)).values with
      | nil => simp only [values,List.getD_nil] at head; contradiction
      | cons first rest => simpa only [retained,values,List.take_succ_cons,List.getD_cons_zero] using head

theorem reciprocal_accepted (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    (SEASeriesInverseWork.compute context (retained context ell s precision) precision).values=some (reciprocal context ell s precision) :=
  SEASeriesUnitConstants.inverse_accepted context _ _ (retained_one context ell s precision he hp)

theorem reciprocal_bounds (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    Bounded (reciprocal context ell s precision) (reciprocalBits context ell s precision) :=
  SEASeriesUnitConstants.inverse_bounds context _ _ _ hp (retained_one context ell s precision he hp)
    (retained_bounds context ell s precision he hp)

theorem reciprocal_length (context : Context) (ell s precision : Nat) (he : 0<ell) (hp : 0<precision) :
    (reciprocal context ell s precision).length=precision :=
  SEASeriesUnitConstants.inverse_length context _ _ hp (retained_one context ell s precision he hp)

theorem reciprocal_one (context : Context) (ell s precision : Nat) : (reciprocal context ell s precision).getD 0 0=1 :=
  SEASeriesUnitConstants.inverse_one context _ _

end Cryptopals.SEAEtaQuotientBounds
