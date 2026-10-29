import SEAClassicRawSemantics
import SEAHeightProgramPositions

set_option autoImplicit false
set_option maxHeartbeats 2000000

/-! Literal scalar schedules after the coefficient sums. Six input slots
hold the sums, original curve parameters, selected b term and row index.
Every inverse, product and final normalization is executed once. Static
register heights price rejected prefixes as well as completed rows. -/
namespace Cryptopals.SEACoefficientRowPrograms

open SEAHeightProgram SEAClassicRawSyntax

inductive Row where
  | seed (denominator : Nat)
  | direct | ode | logarithm | exponential

def code : Row → List (Instruction Operation)
  | .seed denominator =>
    [⟨.neg,0,0⟩, ⟨.constant denominator,0,0⟩, ⟨.inverse,7,0⟩,
     ⟨.mul,6,8⟩, ⟨.normalize,9,0⟩]
  | .direct =>
    [⟨.constant 3,0,0⟩, ⟨.mul,6,0⟩, ⟨.constant 2,0,0⟩,
     ⟨.sub,5,8⟩, ⟨.mul,8,5⟩, ⟨.constant 3,0,0⟩,
     ⟨.add,10,11⟩, ⟨.mul,9,12⟩, ⟨.inverse,13,0⟩,
     ⟨.mul,7,14⟩, ⟨.normalize,15,0⟩]
  | .ode =>
    [⟨.sub,0,1⟩, ⟨.mul,2,3⟩, ⟨.sub,6,7⟩, ⟨.sub,8,4⟩,
     ⟨.constant 2,0,0⟩, ⟨.mul,10,5⟩, ⟨.constant 1,0,0⟩,
     ⟨.add,11,12⟩, ⟨.inverse,13,0⟩, ⟨.mul,9,14⟩,
     ⟨.normalize,15,0⟩, ⟨.sub,5,12⟩, ⟨.mul,17,16⟩,
     ⟨.normalize,18,0⟩]
  | .logarithm =>
    [⟨.mul,0,1⟩, ⟨.sub,6,2⟩, ⟨.constant 2,0,0⟩,
     ⟨.mul,8,5⟩, ⟨.constant 1,0,0⟩, ⟨.add,9,10⟩,
     ⟨.add,9,8⟩, ⟨.mul,11,12⟩, ⟨.inverse,13,0⟩,
     ⟨.mul,7,14⟩, ⟨.normalize,15,0⟩]
  | .exponential =>
    [⟨.inverse,5,0⟩, ⟨.mul,0,6⟩, ⟨.normalize,7,0⟩]

def outputs : Row → List Nat
  | .seed _ => [10]
  | .direct | .logarithm => [16]
  | .ode => [16,19]
  | .exponential => [8]

def runtime (csharp : Bool) (p : Nat) := SEAClassicRawWork.arithmetic csharp p 0 0 0 []

def widths (p bits : Nat) (row : Row) : Widths :=
  propagate (runtime false p) (code row) 6 (fun _ => bits)

def budget (p bits : Nat) (row : Row) : Nat :=
  SEAHeightProgram.budget (runtime false p) (code row) 6 (fun _ => bits)

def compute (csharp : Bool) (p : Nat) (row : Row) (input : Environment) :=
  run (runtime csharp p) (code row) 6 input

theorem outputs_normalized (row : Row) (register : Nat) (member : register ∈ outputs row) :
    6 ≤ register ∧ ∃ instruction, (code row)[register-6]?=some instruction ∧ instruction.operation=.normalize := by
  cases row <;> simp only [outputs,List.mem_cons,List.not_mem_nil,or_false] at member
  all_goals first
    | (subst register; exact ⟨by omega,_,rfl,rfl⟩)
    | (rcases member with rfl | rfl <;> exact ⟨by omega,_,rfl,rfl⟩)

theorem output_heights (p bits : Nat) (row : Row) (register : Nat) (member : register ∈ outputs row) :
    widths p bits row register=p.size := by
  obtain ⟨after,instruction,selected,operation⟩ := outputs_normalized row register member
  have chosen := SEAHeightProgramPositions.selected_height (runtime false p) (code row)
    6 (register-6) p.size (fun _ => bits) instruction selected
    (by intro left right; rw [operation]; rfl)
  simpa only [widths,Nat.add_sub_of_le after] using chosen

theorem complete_bounded (csharp : Bool) (p bits : Nat) (positive : 0<p) (row : Row)
    (input : Environment) (bounded : SEAHeightProgram.Within (fun _ => bits) input) :
    SEAStateResult.Bounded (SEAHeightProgram.Within (widths p bits row)) (fun _ => True)
      (budget p bits row) (compute csharp p row input) := by
  have safe := SEAClassicRawWork.safe csharp p 0 0 positive [] (by simp [SEAElkiesPartialLayout.InputBounded])
  have body := run_bounded (runtime csharp p) (fun _ => True) safe (code row) 6 (fun _ => bits) input bounded
  have heights := SEAHeightProgramSemantics.propagate_congr (runtime csharp p) (runtime false p) rfl
    (code row) 6 (fun _ => bits)
  have prices := SEAHeightProgramSemantics.budget_congr (runtime csharp p) (runtime false p) rfl rfl
    (code row) 6 (fun _ => bits)
  rw [heights,prices] at body
  exact body

theorem returned_bits (csharp : Bool) (p bits : Nat) (positive : 0<p) (row : Row)
    (input answer : Environment) (bounded : SEAHeightProgram.Within (fun _ => bits) input)
    (returned : (compute csharp p row input ()).value=some answer)
    (register : Nat) (member : register ∈ outputs row) : (answer register).natAbs.size ≤ p.size := by
  have valid := ((complete_bounded csharp p bits positive row input bounded).2 () True.intro).2 answer returned register
  simpa only [output_heights p bits row register member] using valid

theorem returned_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (row : Row)
    (input answer : Environment) (returned : (compute csharp p row input ()).value=some answer)
    (register : Nat) (member : register ∈ outputs row) : 0 ≤ answer register ∧ answer register < p := by
  obtain ⟨after,instruction,selected,operation⟩ := outputs_normalized row register member
  have law : ∀ op : Operation, op=.normalize → ∀ left right state value,
      ((runtime csharp p).execute op left right state).value=some value → 0 ≤ value ∧ value<p := by
    intro op equal left right state value found
    subst op
    change some (SEAFieldScalarWork.normalize csharp p left)=some value at found
    cases Option.some.inj found
    exact SEAFieldScalarWork.normalize_canonical csharp p positive left
  have result := SEAHeightProgramPositions.returned_selected (runtime csharp p) (fun op => op=.normalize)
    (fun value => 0 ≤ value ∧ value<p) law (code row) 6 (register-6) input answer ()
    instruction selected operation returned
  simpa only [Nat.add_sub_of_le after] using result

theorem original_registers_preserved (csharp : Bool) (p : Nat) (row : Row) (input answer : Environment)
    (returned : (compute csharp p row input ()).value=some answer) : ∀ i<6, answer i=input i :=
  old_registers (runtime csharp p) (code row) 6 input answer () returned

theorem returned_field_program (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (row : Row)
    (input answer : Environment) (returned : (compute csharp p row input ()).value=some answer) :
    (fun i => (answer i : ZMod p)) =
      SEAHeightProgramSemantics.evaluate (SEAClassicRawSemantics.mathematical p [])
        (code row) 6 (fun i => (input i : ZMod p)) :=
  SEAHeightProgramSemantics.run_decodes (runtime csharp p) _ _
    (SEAClassicRawSemantics.meaning csharp p 0 0 0 []) (code row) 6 input answer () returned

end Cryptopals.SEACoefficientRowPrograms
