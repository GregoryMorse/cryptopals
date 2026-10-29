import SEACoefficientFieldCertificates

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 3000000

/-! Exact prime-field meanings of the source row schedules, including
the independently retained ODE differential. These are conditional only
on the actual row returning: a failed integer inverse is never replaced
by the field's total inverse in an executed computation. -/
namespace Cryptopals.SEACoefficientRowsMeaning

open SEACoefficientRowsWork SEACoefficientRowPrograms

attribute [local irreducible] SEACoefficientRowPrograms.compute
attribute [local irreducible] SEACoefficientRowsWork.direct SEACoefficientRowsWork.ode SEACoefficientRowsWork.exponential

theorem seed_formula (csharp : Bool) (p denominator : Nat) [Fact (Nat.Prime p)]
    (parameter : Int) (answer : SEAHeightProgram.Environment)
    (returned : (seed csharp p denominator parameter).value=some answer) :
    (answer 10 : ZMod p)=-(parameter : ZMod p)/(denominator : ZMod p) := by
  simpa [seedFrame,frame,div_eq_mul_inv] using
    SEACoefficientFieldCertificates.seed csharp p denominator (seedFrame parameter) answer returned

theorem direct_formula (csharp : Bool) (p k : Nat) [Fact (Nat.Prime p)]
    (cells : Nat → Int) (answer : SEAHeightProgram.Environment)
    (returned : (direct csharp p k cells).value=some answer) :
    (answer 16 : ZMod p)=3*((SEACoefficientSums.direct k cells).value : ZMod p)/
      (((k : ZMod p)-2)*(2*(k : ZMod p)+3)) := by
  simpa [directFrame,frame,div_eq_mul_inv] using
    SEACoefficientFieldCertificates.direct csharp p (directFrame k cells) answer
      ((SEACoefficientRowsWork.direct_value csharp p k cells).symm.trans returned)

theorem ode_formula (csharp : Bool) (p n : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (unit differential : Nat → Int) (answer : SEAHeightProgram.Environment)
    (returned : (ode csharp p n a b unit differential).value=some answer) :
    (answer 16 : ZMod p)=
      (((SEACoefficientSums.square n differential).value : ZMod p)-
       ((SEACoefficientSums.cube n unit).value : ZMod p)-
       (a : ZMod p)*(unit (n-2) : ZMod p)-(if n=3 then (b : ZMod p) else 0))/(2*(n : ZMod p)+1) := by
  simpa [odeFrame,frame,div_eq_mul_inv] using
    SEACoefficientFieldCertificates.ode_unit csharp p (odeFrame a b n unit differential) answer
      ((SEACoefficientRowsWork.ode_value csharp p n a b unit differential).symm.trans returned)

theorem differential_formula (csharp : Bool) (p n : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (unit differential : Nat → Int) (answer : SEAHeightProgram.Environment)
    (returned : (ode csharp p n a b unit differential).value=some answer) :
    (answer 19 : ZMod p)=((n : ZMod p)-1)*(answer 16 : ZMod p) := by
  have meaning := SEACoefficientFieldCertificates.ode_differential csharp p
    (odeFrame a b n unit differential) answer
      ((SEACoefficientRowsWork.ode_value csharp p n a b unit differential).symm.trans returned)
  rw [ode_formula csharp p n a b unit differential answer returned]
  simpa [odeFrame,frame,div_eq_mul_inv] using meaning

theorem log_formula (csharp : Bool) (p ell k : Nat) [Fact (Nat.Prime p)]
    (source target : Nat → Int) (answer : SEAHeightProgram.Environment)
    (returned : (logarithm csharp p ell k source target).value=some answer) :
    (answer 16 : ZMod p)=((ell : ZMod p)*(source k : ZMod p)-(target k : ZMod p))/
      ((2*(k : ZMod p)+1)*(2*(k : ZMod p)+2)) := by
  simpa [logFrame,frame,div_eq_mul_inv] using
    SEACoefficientFieldCertificates.logarithm csharp p (logFrame ell k source target) answer returned

theorem exp_formula (csharp : Bool) (p n : Nat) [Fact (Nat.Prime p)]
    (logarithm coefficients : Nat → Int) (answer : SEAHeightProgram.Environment)
    (returned : (exponential csharp p n logarithm coefficients).value=some answer) :
    (answer 8 : ZMod p)=((SEACoefficientSums.exponential n logarithm coefficients).value : ZMod p)/(n : ZMod p) := by
  simpa [expFrame,frame,div_eq_mul_inv] using
    SEACoefficientFieldCertificates.exponential csharp p (expFrame n logarithm coefficients) answer
      ((SEACoefficientRowsWork.exp_value csharp p n logarithm coefficients).symm.trans returned)

theorem direct_source_recurrence (csharp : Bool) (p k : Nat) [Fact (Nat.Prime p)]
    (cells : Nat → Int) (answer : SEAHeightProgram.Environment)
    (returned : (direct csharp p k cells).value=some answer) :
    (answer 16 : ZMod p)=3*(∑ i ∈ Finset.range (k-2),
      (cells (i+1) : ZMod p)*(cells (k-2-i) : ZMod p))/(((k : ZMod p)-2)*(2*(k : ZMod p)+3)) := by
  rw [direct_formula csharp p k cells answer returned,SEACoefficientSumValues.direct_field]

theorem ode_source_recurrence (csharp : Bool) (p n : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (unit differential : Nat → Int) (answer : SEAHeightProgram.Environment)
    (returned : (ode csharp p n a b unit differential).value=some answer) :
    (answer 16 : ZMod p)=
      ((∑ i ∈ Finset.range (n-1), (differential (i+1) : ZMod p)*(differential (n-(i+1)) : ZMod p))-
       (∑ i ∈ Finset.range (n+1), ∑ j ∈ Finset.range (n-i+1),
         (unit i : ZMod p)*(unit j : ZMod p)*(unit (n-i-j) : ZMod p))-
       (a : ZMod p)*(unit (n-2) : ZMod p)-(if n=3 then (b : ZMod p) else 0))/(2*(n : ZMod p)+1) := by
  rw [ode_formula csharp p n a b unit differential answer returned,
    SEACoefficientSumValues.square_field,SEACoefficientSumValues.cube_field]

theorem exp_source_recurrence (csharp : Bool) (p n : Nat) [Fact (Nat.Prime p)]
    (logarithm coefficients : Nat → Int) (answer : SEAHeightProgram.Environment)
    (returned : (exponential csharp p n logarithm coefficients).value=some answer) :
    (answer 8 : ZMod p)=(∑ i ∈ Finset.range n,
      ((i+1 : Nat) : ZMod p)*(logarithm (i+1) : ZMod p)*(coefficients (n-1-i) : ZMod p))/(n : ZMod p) := by
  rw [exp_formula csharp p n logarithm coefficients answer returned,SEACoefficientSumValues.exp_field]

end Cryptopals.SEACoefficientRowsMeaning
