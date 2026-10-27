import SEASeriesExactDivision
import SEASeriesModularWork

set_option autoImplicit false

/-! One coefficient-ring division boundary. Integer exactness and modular
unit guards are distinct, and both complete accepted/rejected costs are
retained. Output heights are derived from original numerator/modulus sizes. -/
namespace Cryptopals.SEASeriesDivisionWork

open SEASeriesReductionWork

def compute (context : Context) (value : Int) (divisor : Nat) : Option Int :=
  match context.modulus with
  | none => SEASeriesExactDivision.compute context.csharp value divisor
  | some p => SEASeriesModularDivision.compute context value divisor p

def cost (context : Context) (value : Int) (divisor : Nat) : Nat :=
  match context.modulus with
  | none => SEASeriesExactDivision.cost context.csharp value divisor+2
  | some p => SEASeriesModularWork.cost context value divisor p+2

def budget (context : Context) (inputBits divisorBits : Nat) : Nat :=
  match context.modulus with
  | none => SEASeriesExactDivision.budget inputBits divisorBits+2
  | some p => SEASeriesModularWork.budget context inputBits divisorBits p+2

def ValidDenominator (context : Context) (divisor : Nat) : Prop :=
  match context.modulus with
  | none => True
  | some p => divisor.Coprime p

theorem integer_returned (context : Context) (value : Int) (divisor : Nat) (answer : Int)
    (integer : context.modulus=none) :
    compute context value divisor=some answer ↔ (divisor : Int) ∣ value ∧ answer=value/divisor := by
  rw [compute,integer]
  exact SEASeriesExactDivision.compute_eq_some_iff context.csharp value divisor answer

theorem modular_returned (context : Context) (value : Int) (divisor p : Nat) (answer : Int)
    (modular : context.modulus=some p) :
    compute context value divisor=some answer ↔ divisor.Coprime p ∧
      answer=(value*(EuclidInverseTrace.terminal (SEASeriesEuclidStart.rawInitial divisor p)).oldS)%(p : Int) := by
  rw [compute,modular]
  exact SEASeriesModularDivision.returned_iff context value divisor p answer modular

theorem complete_cost (context : Context) (value : Int) (divisor inputBits divisorBits : Nat)
    (positive : 0<divisor) (bounded : value.natAbs.size ≤ inputBits) (hd : divisor.size ≤ divisorBits) :
    cost context value divisor ≤ budget context inputBits divisorBits := by
  cases modular : context.modulus with
  | none =>
      have priced := SEASeriesExactDivision.complete_cost context.csharp value divisor inputBits divisorBits positive bounded hd
      simpa only [cost,budget,modular,Nat.add_le_add_iff_right] using priced
  | some p =>
      have priced := SEASeriesModularWork.complete_cost context value divisor p inputBits divisorBits modular bounded hd
      simpa only [cost,budget,modular,Nat.add_le_add_iff_right] using priced

theorem output_bits (context : Context) (value : Int) (divisor inputBits : Nat) (answer : Int)
    (bounded : value.natAbs.size ≤ inputBits) (returned : compute context value divisor=some answer) :
    answer.natAbs.size ≤ outputBits context inputBits := by
  cases modular : context.modulus with
  | none =>
      rw [outputBits,modular]
      apply SEASeriesExactDivision.returned_bits context.csharp value divisor inputBits answer bounded
      simpa only [compute,modular] using returned
  | some p =>
      rw [outputBits,modular]
      apply SEASeriesModularDivision.output_bits context value divisor p answer modular
      simpa only [compute,modular] using returned

theorem host_agreement (left right : Context) (value : Int) (divisor : Nat)
    (same : left.modulus=right.modulus) : compute left value divisor=compute right value divisor := by
  cases modular : left.modulus with
  | none =>
      rw [compute,compute,modular,same.symm.trans modular]
      cases left.csharp <;> cases right.csharp
      · rfl
      · exact (SEASeriesExactDivision.host_agreement value divisor).symm
      · exact SEASeriesExactDivision.host_agreement value divisor
      · rfl
  | some p =>
      rw [compute,compute,modular,same.symm.trans modular]
      exact SEASeriesModularDivision.host_agreement left right value divisor p modular (same.symm.trans modular)

theorem zero_accepted_iff (context : Context) (divisor : Nat) :
    compute context 0 divisor=some 0 ↔ ValidDenominator context divisor := by
  cases modular : context.modulus with
  | none => simp only [compute,ValidDenominator,modular,SEASeriesExactDivision.zero_accepted]
  | some p =>
      rw [compute,ValidDenominator,modular]
      exact SEASeriesModularDivision.zero_accepted_iff context divisor p modular

theorem zero_rejected_iff (context : Context) (divisor : Nat) :
    compute context 0 divisor=none ↔ ¬ValidDenominator context divisor := by
  cases modular : context.modulus with
  | none => simp only [compute,ValidDenominator,modular,SEASeriesExactDivision.zero_accepted,reduceCtorEq,not_true_eq_false]
  | some p =>
      rw [compute,ValidDenominator,modular]
      exact SEASeriesModularDivision.rejected_iff context 0 divisor p modular

theorem zero_no_other_value (context : Context) (divisor : Nat) (answer : Int)
    (returned : compute context 0 divisor=some answer) : answer=0 := by
  cases modular : context.modulus with
  | none =>
      have same := ((integer_returned context 0 divisor answer modular).mp returned).2
      simpa only [Int.zero_ediv] using same
  | some p =>
      have same := ((modular_returned context 0 divisor p answer modular).mp returned).2
      simpa only [zero_mul,Int.zero_emod] using same

theorem budget_mono (context : Context) (inputBits divisorBits larger : Nat) (within : divisorBits ≤ larger) :
    budget context inputBits divisorBits ≤ budget context inputBits larger := by
  cases modular : context.modulus with
  | none =>
      have powered := Nat.pow_le_pow_left (show 2*(inputBits+divisorBits)+1 ≤ 2*(inputBits+larger)+1 by omega) 2
      simp only [budget,modular,SEASeriesExactDivision.budget]
      omega
  | some p =>
      have priced := SEASeriesModularWork.budget_mono context inputBits divisorBits larger p within
      simpa only [budget,modular,Nat.add_le_add_iff_right] using priced

theorem integer_modular_compatible (integer field : Context) (value : Int) (divisor p : Nat)
    (integerAnswer fieldAnswer : Int) (hi : integer.modulus=none) (hf : field.modulus=some p)
    (integerReturned : compute integer value divisor=some integerAnswer)
    (fieldReturned : compute field value divisor=some fieldAnswer) :
    (integerAnswer : ZMod p)=(fieldAnswer : ZMod p) := by
  have integerLaw : (integerAnswer : ZMod p)*(divisor : ZMod p)=(value : ZMod p) := by
    have law := SEASeriesExactDivision.returned_product integer.csharp value divisor integerAnswer
      (by simpa only [compute,hi] using integerReturned)
    have cast := congrArg (fun z : Int => (z : ZMod p)) law
    simpa only [Int.cast_mul,Int.cast_natCast] using cast
  have fieldLaw := SEASeriesModularDivision.returned_product field value divisor p fieldAnswer hf
    (by simpa only [compute,hf] using fieldReturned)
  have unit := ((modular_returned field value divisor p fieldAnswer hf).mp fieldReturned).1
  have positive : 0<p := by have := field.valid p hf; omega
  let factor : ZMod p := SEASeriesModularDivision.coefficient field.csharp divisor p
  have inverse : factor*(divisor : ZMod p)=1 :=
    SEASeriesModularDivision.coefficient_inverse field.csharp divisor p positive unit
  calc
    (integerAnswer : ZMod p) = (integerAnswer : ZMod p)*(factor*(divisor : ZMod p)) := by rw [inverse,mul_one]
    _ = ((integerAnswer : ZMod p)*(divisor : ZMod p))*factor := by ring
    _ = ((fieldAnswer : ZMod p)*(divisor : ZMod p))*factor := by rw [integerLaw,fieldLaw]
    _ = (fieldAnswer : ZMod p)*(factor*(divisor : ZMod p)) := by ring
    _ = (fieldAnswer : ZMod p) := by rw [inverse,mul_one]

end Cryptopals.SEASeriesDivisionWork
