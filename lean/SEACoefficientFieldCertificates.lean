import SEACoefficientRowsWork
import SEAHeightProgramCertificate

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 3000000

/-! Shared certificates for the literal coefficient-row field programs.
Every reached register equation is checked against the actual row code. -/
namespace Cryptopals.SEACoefficientFieldCertificates

open SEACoefficientRowPrograms SEAHeightProgramCertificate

attribute [local irreducible] SEAHeightProgram.run SEAHeightProgramSemantics.evaluate compute

private theorem selected (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (row : Row)
    (input answer : SEAHeightProgram.Environment) (returned : (compute csharp p row input ()).value=some answer)
    (values : Nat → ZMod p) (initial : ∀ i, i<6 → (input i : ZMod p)=values i)
    (certificate : Certificate (SEAClassicRawSemantics.mathematical p []) values (code row) 6)
    (register : Nat) (within : register<6+(code row).length) : (answer register : ZMod p)=values register := by
  exact (congrFun (returned_field_program csharp p row input answer returned) register).trans
    (evaluate_agrees _ values (code row) 6 certificate _ initial register within)

theorem seed (csharp : Bool) (p denominator : Nat) [Fact (Nat.Prime p)]
    (input answer : SEAHeightProgram.Environment) (returned : (compute csharp p (.seed denominator) input ()).value=some answer) :
    (answer 10 : ZMod p)=(-((input 0 : ZMod p)))*(((denominator : ZMod p))⁻¹) := by
  let v0 : ZMod p := input 0
  let v1 : ZMod p := input 1
  let v2 : ZMod p := input 2
  let v3 : ZMod p := input 3
  let v4 : ZMod p := input 4
  let v5 : ZMod p := input 5
  let v6 : ZMod p := -(v0)
  let v7 : ZMod p := (denominator : ZMod p)
  let v8 : ZMod p := (v7)⁻¹
  let v9 : ZMod p := (v6)*(v8)
  let v10 : ZMod p := v9
  let values : Nat → ZMod p := fun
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
    | _ => 0
  have cert : Certificate (SEAClassicRawSemantics.mathematical p []) values (code (.seed denominator)) 6 := by
    simp only [Certificate,code]
    dsimp only [values,SEAClassicRawSemantics.mathematical,v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10]
    norm_num
  exact selected csharp p (.seed denominator) input answer returned values
    (by intro i within; interval_cases i <;> rfl) cert 10 (by simp [code])

theorem direct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (input answer : SEAHeightProgram.Environment) (returned : (compute csharp p .direct input ()).value=some answer) :
    (answer 16 : ZMod p)=(((3 : ZMod p))*((input 0 : ZMod p)))*(((((input 5 : ZMod p))-((2 : ZMod p)))*((((2 : ZMod p))*((input 5 : ZMod p)))+((3 : ZMod p))))⁻¹) := by
  let v0 : ZMod p := input 0
  let v1 : ZMod p := input 1
  let v2 : ZMod p := input 2
  let v3 : ZMod p := input 3
  let v4 : ZMod p := input 4
  let v5 : ZMod p := input 5
  let v6 : ZMod p := (3 : ZMod p)
  let v7 : ZMod p := (v6)*(v0)
  let v8 : ZMod p := (2 : ZMod p)
  let v9 : ZMod p := (v5)-(v8)
  let v10 : ZMod p := (v8)*(v5)
  let v11 : ZMod p := (3 : ZMod p)
  let v12 : ZMod p := (v10)+(v11)
  let v13 : ZMod p := (v9)*(v12)
  let v14 : ZMod p := (v13)⁻¹
  let v15 : ZMod p := (v7)*(v14)
  let v16 : ZMod p := v15
  let values : Nat → ZMod p := fun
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
    | 14 => v14
    | 15 => v15
    | 16 => v16
    | _ => 0
  have cert : Certificate (SEAClassicRawSemantics.mathematical p []) values (code .direct) 6 := by
    simp only [Certificate,code]
    dsimp only [values,SEAClassicRawSemantics.mathematical,v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11,v12,v13,v14,v15,v16]
    norm_num
  exact selected csharp p .direct input answer returned values
    (by intro i within; interval_cases i <;> rfl) cert 16 (by simp [code])

theorem ode_unit (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (input answer : SEAHeightProgram.Environment) (returned : (compute csharp p .ode input ()).value=some answer) :
    (answer 16 : ZMod p)=(((((input 0 : ZMod p))-((input 1 : ZMod p)))-(((input 2 : ZMod p))*((input 3 : ZMod p))))-((input 4 : ZMod p)))*(((((2 : ZMod p))*((input 5 : ZMod p)))+((1 : ZMod p)))⁻¹) := by
  let v0 : ZMod p := input 0
  let v1 : ZMod p := input 1
  let v2 : ZMod p := input 2
  let v3 : ZMod p := input 3
  let v4 : ZMod p := input 4
  let v5 : ZMod p := input 5
  let v6 : ZMod p := (v0)-(v1)
  let v7 : ZMod p := (v2)*(v3)
  let v8 : ZMod p := (v6)-(v7)
  let v9 : ZMod p := (v8)-(v4)
  let v10 : ZMod p := (2 : ZMod p)
  let v11 : ZMod p := (v10)*(v5)
  let v12 : ZMod p := (1 : ZMod p)
  let v13 : ZMod p := (v11)+(v12)
  let v14 : ZMod p := (v13)⁻¹
  let v15 : ZMod p := (v9)*(v14)
  let v16 : ZMod p := v15
  let v17 : ZMod p := (v5)-(v12)
  let v18 : ZMod p := (v17)*(v16)
  let v19 : ZMod p := v18
  let values : Nat → ZMod p := fun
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
    | 14 => v14
    | 15 => v15
    | 16 => v16
    | 17 => v17
    | 18 => v18
    | 19 => v19
    | _ => 0
  have cert : Certificate (SEAClassicRawSemantics.mathematical p []) values (code .ode) 6 := by
    simp only [Certificate,code]
    dsimp only [values,SEAClassicRawSemantics.mathematical,v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11,v12,v13,v14,v15,v16,v17,v18,v19]
    norm_num
  exact selected csharp p .ode input answer returned values
    (by intro i within; interval_cases i <;> rfl) cert 16 (by simp [code])

theorem ode_differential (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (input answer : SEAHeightProgram.Environment) (returned : (compute csharp p .ode input ()).value=some answer) :
    (answer 19 : ZMod p)=(((input 5 : ZMod p))-((1 : ZMod p)))*((((((input 0 : ZMod p))-((input 1 : ZMod p)))-(((input 2 : ZMod p))*((input 3 : ZMod p))))-((input 4 : ZMod p)))*(((((2 : ZMod p))*((input 5 : ZMod p)))+((1 : ZMod p)))⁻¹)) := by
  let v0 : ZMod p := input 0
  let v1 : ZMod p := input 1
  let v2 : ZMod p := input 2
  let v3 : ZMod p := input 3
  let v4 : ZMod p := input 4
  let v5 : ZMod p := input 5
  let v6 : ZMod p := (v0)-(v1)
  let v7 : ZMod p := (v2)*(v3)
  let v8 : ZMod p := (v6)-(v7)
  let v9 : ZMod p := (v8)-(v4)
  let v10 : ZMod p := (2 : ZMod p)
  let v11 : ZMod p := (v10)*(v5)
  let v12 : ZMod p := (1 : ZMod p)
  let v13 : ZMod p := (v11)+(v12)
  let v14 : ZMod p := (v13)⁻¹
  let v15 : ZMod p := (v9)*(v14)
  let v16 : ZMod p := v15
  let v17 : ZMod p := (v5)-(v12)
  let v18 : ZMod p := (v17)*(v16)
  let v19 : ZMod p := v18
  let values : Nat → ZMod p := fun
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
    | 14 => v14
    | 15 => v15
    | 16 => v16
    | 17 => v17
    | 18 => v18
    | 19 => v19
    | _ => 0
  have cert : Certificate (SEAClassicRawSemantics.mathematical p []) values (code .ode) 6 := by
    simp only [Certificate,code]
    dsimp only [values,SEAClassicRawSemantics.mathematical,v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11,v12,v13,v14,v15,v16,v17,v18,v19]
    norm_num
  exact selected csharp p .ode input answer returned values
    (by intro i within; interval_cases i <;> rfl) cert 19 (by simp [code])

theorem logarithm (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (input answer : SEAHeightProgram.Environment) (returned : (compute csharp p .logarithm input ()).value=some answer) :
    (answer 16 : ZMod p)=((((input 0 : ZMod p))*((input 1 : ZMod p)))-((input 2 : ZMod p)))*((((((2 : ZMod p))*((input 5 : ZMod p)))+((1 : ZMod p)))*((((2 : ZMod p))*((input 5 : ZMod p)))+((2 : ZMod p))))⁻¹) := by
  let v0 : ZMod p := input 0
  let v1 : ZMod p := input 1
  let v2 : ZMod p := input 2
  let v3 : ZMod p := input 3
  let v4 : ZMod p := input 4
  let v5 : ZMod p := input 5
  let v6 : ZMod p := (v0)*(v1)
  let v7 : ZMod p := (v6)-(v2)
  let v8 : ZMod p := (2 : ZMod p)
  let v9 : ZMod p := (v8)*(v5)
  let v10 : ZMod p := (1 : ZMod p)
  let v11 : ZMod p := (v9)+(v10)
  let v12 : ZMod p := (v9)+(v8)
  let v13 : ZMod p := (v11)*(v12)
  let v14 : ZMod p := (v13)⁻¹
  let v15 : ZMod p := (v7)*(v14)
  let v16 : ZMod p := v15
  let values : Nat → ZMod p := fun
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
    | 14 => v14
    | 15 => v15
    | 16 => v16
    | _ => 0
  have cert : Certificate (SEAClassicRawSemantics.mathematical p []) values (code .logarithm) 6 := by
    simp only [Certificate,code]
    dsimp only [values,SEAClassicRawSemantics.mathematical,v0,v1,v2,v3,v4,v5,v6,v7,v8,v9,v10,v11,v12,v13,v14,v15,v16]
    norm_num
  exact selected csharp p .logarithm input answer returned values
    (by intro i within; interval_cases i <;> rfl) cert 16 (by simp [code])

theorem exponential (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (input answer : SEAHeightProgram.Environment) (returned : (compute csharp p .exponential input ()).value=some answer) :
    (answer 8 : ZMod p)=((input 0 : ZMod p))*(((input 5 : ZMod p))⁻¹) := by
  let v0 : ZMod p := input 0
  let v1 : ZMod p := input 1
  let v2 : ZMod p := input 2
  let v3 : ZMod p := input 3
  let v4 : ZMod p := input 4
  let v5 : ZMod p := input 5
  let v6 : ZMod p := (v5)⁻¹
  let v7 : ZMod p := (v0)*(v6)
  let v8 : ZMod p := v7
  let values : Nat → ZMod p := fun
    | 0 => v0
    | 1 => v1
    | 2 => v2
    | 3 => v3
    | 4 => v4
    | 5 => v5
    | 6 => v6
    | 7 => v7
    | 8 => v8
    | _ => 0
  have cert : Certificate (SEAClassicRawSemantics.mathematical p []) values (code .exponential) 6 := by
    simp only [Certificate,code]
    dsimp only [values,SEAClassicRawSemantics.mathematical,v0,v1,v2,v3,v4,v5,v6,v7,v8]
    norm_num
  exact selected csharp p .exponential input answer returned values
    (by intro i within; interval_cases i <;> rfl) cert 8 (by simp [code])

end Cryptopals.SEACoefficientFieldCertificates
