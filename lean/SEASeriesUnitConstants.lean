import SEASeriesPowerSemantics
import SEASeriesInverseWork

set_option autoImplicit false

/-! Exact integer leading cells of the generated series reports. This is
stronger than a congruence: it derives the raw constant-one guard needed
by the next inverse call, over both integer and composite-modulus rings. -/
namespace Cryptopals.SEASeriesUnitConstants

open SEASeriesReductionWork

theorem normalize_zero (context : Context) : normalize context 0=0 := by
  cases mode : context.modulus with
  | none => exact integer_exact context 0 mode
  | some p => rw [modular_exact context 0 p mode]; exact Int.zero_emod _

theorem normalize_one (context : Context) : normalize context 1=1 := by
  cases mode : context.modulus with
  | none => exact integer_exact context 1 mode
  | some p =>
      rw [modular_exact context 1 p mode]
      apply Int.emod_eq_of_lt (by decide)
      have := context.valid p mode
      omega

theorem product_constant (context : Context) (left right : List Int) (precision : Nat) (positive : 0<precision) :
    (SEASeriesMultiplyWork.multiply context left right precision).values.getD 0 0=
      normalize context (left.getD 0 0*right.getD 0 0) := by
  rw [SEASeriesMultiplyWork.result_coefficient context left right precision 0 positive,
    SEASeriesMultiplyWork.coefficient_exact]
  simp only [SEAEtaPhase.convolutionCoefficient,Finset.sum_range_succ,Finset.range_zero,Finset.sum_empty,
    zero_add,Nat.sub_zero]

theorem product_one (context : Context) (left right : List Int) (precision : Nat) (positive : 0<precision)
    (hl : left.getD 0 0=1) (hr : right.getD 0 0=1) :
    (SEASeriesMultiplyWork.multiply context left right precision).values.getD 0 0=1 := by
  rw [product_constant context left right precision positive,hl,hr,one_mul,normalize_one]

theorem update_one (context : Context) (result base : List Int) (precision exponent : Nat) (positive : 0<precision)
    (hr : result.getD 0 0=1) (hb : base.getD 0 0=1) :
    (SEASeriesPowerWork.update context result base precision exponent).values.getD 0 0=1 := by
  unfold SEASeriesPowerWork.update
  split
  · exact product_one context result base precision positive hr hb
  · exact hr

theorem power_run_one (context : Context) (precision exponent : Nat) (result base : List Int) (positive : 0<precision)
    (hr : result.getD 0 0=1) (hb : base.getD 0 0=1) :
    (SEASeriesPowerWork.run context precision exponent result base).values.getD 0 0=1 := by
  induction exponent using Nat.strong_induction_on generalizing result base with
  | h exponent ih =>
      cases exponent with
      | zero => simpa only [SEASeriesPowerWork.run] using hr
      | succ n =>
          have first := update_one context result base precision (n+1) positive hr hb
          have square := product_one context base base precision positive hb hb
          rw [SEASeriesPowerWork.run]
          dsimp only
          split
          · exact first
          · exact ih ((n+1)/2) (by omega) _ _ first square

theorem power_one (context : Context) (input : List Int) (precision exponent : Nat) (positive : 0<precision)
    (head : input.getD 0 0=1) :
    (SEASeriesPowerWork.compute context input precision exponent).values.getD 0 0=1 :=
  power_run_one context precision exponent (SEASeriesPowerWork.one precision) input positive rfl head

theorem inverse_step_head (context : Context) (input filled : List Int) (head : filled.getD 0 0=1) :
    (SEASeriesInverseStep.step context input filled).values.getD 0 0=1 := by
  cases filled with
  | nil => simp only [List.getD_nil] at head; contradiction
  | cons value rest =>
      simpa only [SEASeriesInverseStep.step,List.cons_append,List.getD_cons_zero] using head

theorem inverse_run_head (context : Context) (input filled : List Int) (rounds : Nat) (head : filled.getD 0 0=1) :
    (SEASeriesInverseLoop.run context input rounds filled).values.getD 0 0=1 := by
  induction rounds generalizing filled with
  | zero => exact head
  | succ n ih => exact ih _ (inverse_step_head context input filled head)

def inverseData (context : Context) (input : List Int) (precision : Nat) : List Int :=
  (SEASeriesInverseLoop.run context input (precision-1) [1]).values

theorem inverse_accepted (context : Context) (input : List Int) (precision : Nat) (head : input.getD 0 0=1) :
    (SEASeriesInverseWork.compute context input precision).values=some (inverseData context input precision) := by
  have nonempty : input≠[] := by intro empty; simp only [empty,List.getD_nil] at head; contradiction
  exact SEASeriesInverseWork.accepted_values context input precision ⟨nonempty,head⟩

theorem inverse_one (context : Context) (input : List Int) (precision : Nat) :
    (inverseData context input precision).getD 0 0=1 := inverse_run_head context input [1] (precision-1) rfl

theorem inverse_length (context : Context) (input : List Int) (precision : Nat) (positive : 0<precision)
    (head : input.getD 0 0=1) : (inverseData context input precision).length=precision :=
  SEASeriesInverseWork.output_length context input _ precision positive (inverse_accepted context input precision head)

theorem inverse_bounds (context : Context) (input : List Int) (precision inputBits : Nat) (positive : 0<precision)
    (head : input.getD 0 0=1) (bounded : Bounded input inputBits) :
    Bounded (inverseData context input precision) (SEASeriesInverseState.filledBits context precision inputBits) :=
  SEASeriesInverseWork.output_bounds context input _ precision inputBits positive bounded (inverse_accepted context input precision head)

end Cryptopals.SEASeriesUnitConstants
