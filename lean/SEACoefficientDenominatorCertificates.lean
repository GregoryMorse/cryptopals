import SEACoefficientRowLayout
import SEAHeightProgramCertificate

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! Exact integer denominators of the literal row prefixes. Each private
certificate checks every prefix register equation against the actual code.
The public theorem identifies the inverse operand of every reached row. -/
namespace Cryptopals.SEACoefficientDenominatorCertificates

open SEAHeightProgram SEAHeightProgramSemantics SEAHeightProgramCertificate
open SEACoefficientRowPrograms SEACoefficientRowLayout

attribute [local irreducible] evaluate

private theorem seed (seedDenominator : Nat) (input : Environment) :
    evaluate integer (beforeInverse (.seed seedDenominator)) 6 input (operand (.seed seedDenominator))=denominator (.seed seedDenominator) input := by
  let v0 : Int := input 0
  let v1 : Int := input 1
  let v2 : Int := input 2
  let v3 : Int := input 3
  let v4 : Int := input 4
  let v5 : Int := input 5
  let v6 : Int := -v0
  let v7 : Int := seedDenominator
  let values : Nat → Int := fun
    | 0 => v0
    | 1 => v1
    | 2 => v2
    | 3 => v3
    | 4 => v4
    | 5 => v5
    | 6 => v6
    | 7 => v7
    | _ => 0
  have certificate : Certificate integer values (beforeInverse (.seed seedDenominator)) 6 := by
    change Certificate integer values [⟨.neg,0,0⟩, ⟨.constant seedDenominator,0,0⟩] 6
    simp only [Certificate]
    dsimp only [values,integer,v0,v1,v2,v3,v4,v5,v6,v7]
    norm_num
  have value := evaluate_agrees integer values (beforeInverse (.seed seedDenominator)) 6 certificate input
    (by intro i within; interval_cases i <;> rfl) 7 (by simp [beforeInverse,inverseIndex,code])
  simpa only [operand,denominator,values] using value

private theorem direct (input : Environment) :
    evaluate integer (beforeInverse .direct) 6 input (operand .direct)=denominator .direct input := by
  let v0 : Int := input 0
  let v1 : Int := input 1
  let v2 : Int := input 2
  let v3 : Int := input 3
  let v4 : Int := input 4
  let v5 : Int := input 5
  let v6 : Int := 3
  let v7 : Int := v6*v0
  let v8 : Int := 2
  let v9 : Int := v5-v8
  let v10 : Int := v8*v5
  let v11 : Int := 3
  let v12 : Int := v10+v11
  let v13 : Int := v9*v12
  let values : Nat → Int := fun
    | 0 => v0
    | 1 => v1
    | 2 => v2
    | 3 => v3
    | 4 => v4
    | 5 => v5
    | 6 => v6
    | 7 => v7
    | 8 => v8
    | 9 => v9
    | 10 => v10
    | 11 => v11
    | 12 => v12
    | 13 => v13
    | _ => 0
  have certificate : Certificate integer values (beforeInverse .direct) 6 := by
    change Certificate integer values [⟨.constant 3,0,0⟩, ⟨.mul,6,0⟩, ⟨.constant 2,0,0⟩, ⟨.sub,5,8⟩, ⟨.mul,8,5⟩, ⟨.constant 3,0,0⟩, ⟨.add,10,11⟩, ⟨.mul,9,12⟩] 6
    simp only [Certificate]
    dsimp only [values,integer,v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11,v12,v13]
    norm_num
  have value := evaluate_agrees integer values (beforeInverse .direct) 6 certificate input
    (by intro i within; interval_cases i <;> rfl) 13 (by simp [beforeInverse,inverseIndex,code])
  simpa only [operand,denominator,values] using value

private theorem ode (input : Environment) :
    evaluate integer (beforeInverse .ode) 6 input (operand .ode)=denominator .ode input := by
  let v0 : Int := input 0
  let v1 : Int := input 1
  let v2 : Int := input 2
  let v3 : Int := input 3
  let v4 : Int := input 4
  let v5 : Int := input 5
  let v6 : Int := v0-v1
  let v7 : Int := v2*v3
  let v8 : Int := v6-v7
  let v9 : Int := v8-v4
  let v10 : Int := 2
  let v11 : Int := v10*v5
  let v12 : Int := 1
  let v13 : Int := v11+v12
  let values : Nat → Int := fun
    | 0 => v0
    | 1 => v1
    | 2 => v2
    | 3 => v3
    | 4 => v4
    | 5 => v5
    | 6 => v6
    | 7 => v7
    | 8 => v8
    | 9 => v9
    | 10 => v10
    | 11 => v11
    | 12 => v12
    | 13 => v13
    | _ => 0
  have certificate : Certificate integer values (beforeInverse .ode) 6 := by
    change Certificate integer values [⟨.sub,0,1⟩, ⟨.mul,2,3⟩, ⟨.sub,6,7⟩, ⟨.sub,8,4⟩, ⟨.constant 2,0,0⟩, ⟨.mul,10,5⟩, ⟨.constant 1,0,0⟩, ⟨.add,11,12⟩] 6
    simp only [Certificate]
    dsimp only [values,integer,v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11,v12,v13]
    norm_num
  have value := evaluate_agrees integer values (beforeInverse .ode) 6 certificate input
    (by intro i within; interval_cases i <;> rfl) 13 (by simp [beforeInverse,inverseIndex,code])
  simpa only [operand,denominator,values] using value

private theorem logarithm (input : Environment) :
    evaluate integer (beforeInverse .logarithm) 6 input (operand .logarithm)=denominator .logarithm input := by
  let v0 : Int := input 0
  let v1 : Int := input 1
  let v2 : Int := input 2
  let v3 : Int := input 3
  let v4 : Int := input 4
  let v5 : Int := input 5
  let v6 : Int := v0*v1
  let v7 : Int := v6-v2
  let v8 : Int := 2
  let v9 : Int := v8*v5
  let v10 : Int := 1
  let v11 : Int := v9+v10
  let v12 : Int := v9+v8
  let v13 : Int := v11*v12
  let values : Nat → Int := fun
    | 0 => v0
    | 1 => v1
    | 2 => v2
    | 3 => v3
    | 4 => v4
    | 5 => v5
    | 6 => v6
    | 7 => v7
    | 8 => v8
    | 9 => v9
    | 10 => v10
    | 11 => v11
    | 12 => v12
    | 13 => v13
    | _ => 0
  have certificate : Certificate integer values (beforeInverse .logarithm) 6 := by
    change Certificate integer values [⟨.mul,0,1⟩, ⟨.sub,6,2⟩, ⟨.constant 2,0,0⟩, ⟨.mul,8,5⟩, ⟨.constant 1,0,0⟩, ⟨.add,9,10⟩, ⟨.add,9,8⟩, ⟨.mul,11,12⟩] 6
    simp only [Certificate]
    dsimp only [values,integer,v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11,v12,v13]
    norm_num
  have value := evaluate_agrees integer values (beforeInverse .logarithm) 6 certificate input
    (by intro i within; interval_cases i <;> rfl) 13 (by simp [beforeInverse,inverseIndex,code])
  simpa only [operand,denominator,values] using value

private theorem exponential (input : Environment) :
    evaluate integer (beforeInverse .exponential) 6 input (operand .exponential)=denominator .exponential input := by
  let v0 : Int := input 0
  let v1 : Int := input 1
  let v2 : Int := input 2
  let v3 : Int := input 3
  let v4 : Int := input 4
  let v5 : Int := input 5
  let values : Nat → Int := fun
    | 0 => v0
    | 1 => v1
    | 2 => v2
    | 3 => v3
    | 4 => v4
    | 5 => v5
    | _ => 0
  have certificate : Certificate integer values (beforeInverse .exponential) 6 := by
    change Certificate integer values [] 6
    trivial
  have value := evaluate_agrees integer values (beforeInverse .exponential) 6 certificate input
    (by intro i within; interval_cases i <;> rfl) 5 (by simp [beforeInverse,inverseIndex,code])
  simpa only [operand,denominator,values] using value

theorem evaluated_denominator (row : Row) (input : Environment) :
    evaluate integer (beforeInverse row) 6 input (operand row)=denominator row input := by
  cases row with
  | seed n => exact seed n input
  | direct => exact direct input
  | ode => exact ode input
  | logarithm => exact logarithm input
  | exponential => exact exponential input

theorem returned_denominator (csharp : Bool) (p : Nat) (row : Row) (input answer : Environment)
    (returned : (run (runtime csharp p) (beforeInverse row) 6 input ()).value=some answer) :
    answer (operand row)=denominator row input := by
  rw [prefix_integer csharp p row input answer returned]
  exact evaluated_denominator row input

end Cryptopals.SEACoefficientDenominatorCertificates
