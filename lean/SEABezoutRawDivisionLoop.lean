import SEABezoutRawRowWork
import SchoofDivisionLoopWork

set_option autoImplicit false
set_option Elab.async false

/-! Price the existing generated divider with raw signed divisor cells.
Remainders and quotient factors stay canonical after each reached row;
the divisor's original coefficient envelope is retained unchanged. -/
namespace Cryptopals.SEABezoutRawDivisionLoop

open SchoofIntBridge SchoofCanonicalCoefficients SchoofDivisionLoopWork

def perRowBudget (fieldBits coefficientBits degree : Nat) : Nat :=
  SchoofSubtractionRowWork.factorBudget fieldBits+(degree+1)*SEABezoutRawRowWork.updateBudget fieldBits coefficientBits+8

variable (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p)*(inverseLead : ZMod p)=1)

theorem reached_cost_bound (fieldBits coefficientBits : Nat) (within : p<2^fieldBits) (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index<quotient.length), index<values.length-initial.length → quotient.get ⟨index,within⟩=0)
    (valid : Canonical p values) (bounded : SEASeriesReductionWork.Bounded (initial++[lead]) coefficientBits)
    (inverseValid : Cell p inverseLead) :
    let report := run p initial lead inverseLead inverseLaw values quotient space unused
    report.cost ≤ report.rows*perRowBudget fieldBits coefficientBits initial.length+report.pops+1 := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  fun_induction run p initial lead inverseLead inverseLaw values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd top topRange factor
      updated reduced shorter quotientRange nextQuotient nextSpace nextUnused later trimmed _ _ ih =>
      have factorValid : Cell p factor := modulo_cell p positive _
      have rowValid := row_canonical p positive sourceValues (initial++[lead]) offset factor atEnd.le valid
      have nextValid := trim_canonical p updated rowValid
      have laterBound := ih nextValid
      have factorBound := SchoofSubtractionRowWork.factor_cost_bound p fieldBits positive within
        (sourceValues.get ⟨top,topRange⟩) inverseLead (get_cell p sourceValues top topRange valid) inverseValid
      have rowBound := SEABezoutRawRowWork.row_cost_bound p fieldBits coefficientBits positive within
        sourceValues (initial++[lead]) offset factor atEnd.le valid bounded factorValid
      have trimCount := SchoofTrimWork.checks_exact updated
      dsimp only [later,trimmed] at *
      simp only [List.length_append,List.length_singleton] at rowBound
      rw [Nat.add_mul,Nat.one_mul]
      unfold perRowBudget at *
      omega
  | case2 => simp only [Nat.zero_mul,Nat.zero_add,le_refl]

theorem complete_cost (fieldBits coefficientBits : Nat) (within : p<2^fieldBits) (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index<quotient.length), index<values.length-initial.length → quotient.get ⟨index,within⟩=0)
    (valid : Canonical p values) (bounded : SEASeriesReductionWork.Bounded (initial++[lead]) coefficientBits)
    (inverseValid : Cell p inverseLead) :
    (run p initial lead inverseLead inverseLaw values quotient space unused).cost ≤
      (values.length-initial.length)*perRowBudget fieldBits coefficientBits initial.length+values.length+1 := by
  have reached := reached_cost_bound p initial lead inverseLead inverseLaw fieldBits coefficientBits within values quotient space unused valid bounded inverseValid
  have rows := rows_bound p initial lead inverseLead inverseLaw values quotient space unused
  have pops := pops_telescope p initial lead inverseLead inverseLaw values quotient space unused
  have scaled := Nat.mul_le_mul_right (perRowBudget fieldBits coefficientBits initial.length) rows
  omega

omit [Fact (Nat.Prime p)] in
theorem per_row_mono (fieldBits coefficientBits small large : Nat) (within : small≤large) :
    perRowBudget fieldBits coefficientBits small ≤ perRowBudget fieldBits coefficientBits large := by
  have scaled := Nat.mul_le_mul_right (SEABezoutRawRowWork.updateBudget fieldBits coefficientBits) (Nat.add_le_add_right within 1)
  unfold perRowBudget
  omega

end Cryptopals.SEABezoutRawDivisionLoop
