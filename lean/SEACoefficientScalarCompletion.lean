import SEACoefficientRowCompletion
import SEACoefficientRowsWork

set_option autoImplicit false
set_option Elab.async false

/-! Completion of the actual cached scalar rows from their original index
denominators. No prefix, measured height or successful execution is supplied.
The ODE rejection interface also records the necessary denominator condition. -/
namespace Cryptopals.SEACoefficientScalarCompletion

open SEACoefficientRowsWork

attribute [local irreducible] SEACoefficientRowPrograms.compute direct ode exponential

private theorem seed_denominator (p denominator : Nat) (parameter : Int) :
    (SEACoefficientRowLayout.denominator (.seed denominator) (seedFrame parameter) : ZMod p)=(denominator : ZMod p) := by
  simp [SEACoefficientRowLayout.denominator]

private theorem direct_denominator (p k : Nat) (large : 3 ≤ k) (cells : Nat → Int) :
    (SEACoefficientRowLayout.denominator .direct (directFrame k cells) : ZMod p)=
      (((k-2)*(2*k+3) : Nat) : ZMod p) := by
  simp [SEACoefficientRowLayout.denominator,directFrame,frame,Nat.cast_sub (by omega : 2 ≤ k)]

private theorem ode_denominator (p n : Nat) (a b : Int) (unit differential : Nat → Int) :
    (SEACoefficientRowLayout.denominator .ode (odeFrame a b n unit differential) : ZMod p)=
      ((2*n+1 : Nat) : ZMod p) := by
  simp [SEACoefficientRowLayout.denominator,odeFrame,frame]

private theorem log_denominator (p ell k : Nat) (source target : Nat → Int) :
    (SEACoefficientRowLayout.denominator .logarithm (logFrame ell k source target) : ZMod p)=
      (((2*k+1)*(2*k+2) : Nat) : ZMod p) := by
  simp [SEACoefficientRowLayout.denominator,logFrame,frame]

private theorem exp_denominator (p n : Nat) (logarithm coefficients : Nat → Int) :
    (SEACoefficientRowLayout.denominator .exponential (expFrame n logarithm coefficients) : ZMod p)=(n : ZMod p) := by
  simp [SEACoefficientRowLayout.denominator,expFrame,frame]

theorem seed_returns (csharp : Bool) (p denominator : Nat) [Fact (Nat.Prime p)] (parameter : Int)
    (unit : (denominator : ZMod p)≠0) : ∃ answer, (seed csharp p denominator parameter).value=some answer := by
  obtain ⟨answer,returned⟩ := SEACoefficientRowCompletion.returns_of_unit csharp p (.seed denominator) (seedFrame parameter)
    (by rw [seed_denominator]; exact unit)
  exact ⟨answer,returned⟩

theorem direct_returns (csharp : Bool) (p k : Nat) [Fact (Nat.Prime p)] (large : 3 ≤ k) (cells : Nat → Int)
    (unit : (((k-2)*(2*k+3) : Nat) : ZMod p)≠0) : ∃ answer, (direct csharp p k cells).value=some answer := by
  obtain ⟨answer,returned⟩ := SEACoefficientRowCompletion.returns_of_unit csharp p .direct (directFrame k cells)
    (by rw [direct_denominator p k large cells]; exact unit)
  exact ⟨answer,(direct_value csharp p k cells).trans returned⟩

theorem ode_returns (csharp : Bool) (p n : Nat) [Fact (Nat.Prime p)] (a b : Int) (unit differential : Nat → Int)
    (nonzero : ((2*n+1 : Nat) : ZMod p)≠0) :
    ∃ answer, (ode csharp p n a b unit differential).value=some answer := by
  obtain ⟨answer,returned⟩ := SEACoefficientRowCompletion.returns_of_unit csharp p .ode (odeFrame a b n unit differential)
    (by rw [ode_denominator]; exact nonzero)
  exact ⟨answer,(ode_value csharp p n a b unit differential).trans returned⟩

theorem log_returns (csharp : Bool) (p ell k : Nat) [Fact (Nat.Prime p)] (source target : Nat → Int)
    (unit : (((2*k+1)*(2*k+2) : Nat) : ZMod p)≠0) :
    ∃ answer, (logarithm csharp p ell k source target).value=some answer := by
  obtain ⟨answer,returned⟩ := SEACoefficientRowCompletion.returns_of_unit csharp p .logarithm (logFrame ell k source target)
    (by rw [log_denominator]; exact unit)
  exact ⟨answer,returned⟩

theorem exp_returns (csharp : Bool) (p n : Nat) [Fact (Nat.Prime p)] (logarithm coefficients : Nat → Int)
    (unit : (n : ZMod p)≠0) : ∃ answer, (exponential csharp p n logarithm coefficients).value=some answer := by
  obtain ⟨answer,returned⟩ := SEACoefficientRowCompletion.returns_of_unit csharp p .exponential (expFrame n logarithm coefficients)
    (by rw [exp_denominator]; exact unit)
  exact ⟨answer,(exp_value csharp p n logarithm coefficients).trans returned⟩

theorem seed_returned_unit (csharp : Bool) (p denominator : Nat) [Fact (Nat.Prime p)] (parameter : Int)
    (answer : SEAHeightProgram.Environment) (returned : (seed csharp p denominator parameter).value=some answer) :
    (denominator : ZMod p)≠0 := by
  have nonzero := SEACoefficientRowCompletion.returned_requires_unit csharp p (.seed denominator)
    (seedFrame parameter) answer returned
  rwa [seed_denominator] at nonzero

theorem direct_returned_unit (csharp : Bool) (p k : Nat) [Fact (Nat.Prime p)] (large : 3 ≤ k) (cells : Nat → Int)
    (answer : SEAHeightProgram.Environment) (returned : (direct csharp p k cells).value=some answer) :
    (((k-2)*(2*k+3) : Nat) : ZMod p)≠0 := by
  have nonzero := SEACoefficientRowCompletion.returned_requires_unit csharp p .direct (directFrame k cells)
    answer ((direct_value csharp p k cells).symm.trans returned)
  rwa [direct_denominator p k large cells] at nonzero

theorem ode_returned_unit (csharp : Bool) (p n : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (unit differential : Nat → Int) (answer : SEAHeightProgram.Environment)
    (returned : (ode csharp p n a b unit differential).value=some answer) : ((2*n+1 : Nat) : ZMod p)≠0 := by
  have nonzero := SEACoefficientRowCompletion.returned_requires_unit csharp p .ode
    (odeFrame a b n unit differential) answer ((ode_value csharp p n a b unit differential).symm.trans returned)
  rwa [ode_denominator] at nonzero

theorem ode_zero_rejects (csharp : Bool) (p n : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (unit differential : Nat → Int) (zero : ((2*n+1 : Nat) : ZMod p)=0) :
    (ode csharp p n a b unit differential).value=none := by
  rw [ode_value]
  apply SEACoefficientRowCompletion.zero_rejects
  rwa [ode_denominator]

end Cryptopals.SEACoefficientScalarCompletion
