import SEAClassicRawSemantics
import SEAHeightProgramPositions
import SEAHeightProgramTotal

set_option autoImplicit false
set_option Elab.async false

/-! A6d.2e.3d.1: the exact division-free Newton/Vélu arithmetic
after the conditional coefficient reads. Slots 0..5 contain c1,c2,c3,a,b,d.
The five source reductions occur at s1,s2,s3,targetA,targetB. -/
namespace Cryptopals.SEAVeluRowPrograms

open SEAHeightProgram SEAClassicRawSyntax

def code : List (Instruction Operation) :=
  [⟨.neg,0,0⟩, ⟨.normalize,6,0⟩,
   ⟨.mul,0,0⟩, ⟨.constant 2,0,0⟩, ⟨.mul,9,1⟩, ⟨.sub,8,10⟩, ⟨.normalize,11,0⟩,
   ⟨.neg,0,0⟩, ⟨.mul,13,12⟩, ⟨.mul,1,7⟩, ⟨.sub,14,15⟩,
   ⟨.constant 3,0,0⟩, ⟨.mul,17,2⟩, ⟨.sub,16,18⟩, ⟨.normalize,19,0⟩,
   ⟨.constant 6,0,0⟩, ⟨.mul,21,12⟩, ⟨.constant 2,0,0⟩,
   ⟨.mul,23,3⟩, ⟨.mul,24,5⟩, ⟨.add,22,25⟩,
   ⟨.constant 5,0,0⟩, ⟨.mul,27,26⟩, ⟨.sub,3,28⟩, ⟨.normalize,29,0⟩,
   ⟨.constant 10,0,0⟩, ⟨.mul,31,20⟩, ⟨.constant 6,0,0⟩,
   ⟨.mul,33,3⟩, ⟨.mul,34,7⟩, ⟨.add,32,35⟩,
   ⟨.constant 4,0,0⟩, ⟨.mul,37,4⟩, ⟨.mul,38,5⟩, ⟨.add,36,39⟩,
   ⟨.constant 7,0,0⟩, ⟨.mul,41,40⟩, ⟨.sub,4,42⟩, ⟨.normalize,43,0⟩]

def outputs : List Nat := [30,44,7]

def runtime (csharp : Bool) (p : Nat) := SEAClassicRawWork.arithmetic csharp p 0 0 0 []

def widths (p bits : Nat) : Widths := propagate (runtime false p) code 6 (fun _ => bits)

def budget (p bits : Nat) : Nat := SEAHeightProgram.budget (runtime false p) code 6 (fun _ => bits)

def compute (csharp : Bool) (p : Nat) (input : Environment) := run (runtime csharp p) code 6 input

def allowed : Operation → Bool
  | .constant _ | .neg | .add | .sub | .mul | .normalize => true
  | _ => false

theorem code_length : code.length=39 := rfl

theorem code_allowed : code.all (fun instruction => allowed instruction.operation)=true := by decide

theorem outputs_normalized (register : Nat) (member : register∈outputs) :
    6 ≤ register ∧ ∃ instruction, code[register-6]?=some instruction ∧ instruction.operation=.normalize := by
  simp only [outputs,List.mem_cons,List.not_mem_nil,or_false] at member
  rcases member with rfl | rfl | rfl <;> exact ⟨by omega,_,rfl,rfl⟩

theorem output_heights (p bits register : Nat) (member : register∈outputs) : widths p bits register=p.size := by
  obtain ⟨after,instruction,selected,operation⟩ := outputs_normalized register member
  have chosen := SEAHeightProgramPositions.selected_height (runtime false p) code 6 (register-6) p.size
    (fun _ => bits) instruction selected (by intro left right; rw [operation]; rfl)
  simpa only [widths,Nat.add_sub_of_le after] using chosen

theorem complete_bounded (csharp : Bool) (p bits : Nat) (positive : 0<p)
    (input : Environment) (bounded : Within (fun _ => bits) input) :
    SEAStateResult.Bounded (Within (widths p bits)) (fun _ => True) (budget p bits) (compute csharp p input) := by
  have safe := SEAClassicRawWork.safe csharp p 0 0 positive [] (by simp [SEAElkiesPartialLayout.InputBounded])
  have body := run_bounded (runtime csharp p) (fun _ => True) safe code 6 (fun _ => bits) input bounded
  have heights := SEAHeightProgramSemantics.propagate_congr (runtime csharp p) (runtime false p) rfl code 6 (fun _ => bits)
  have prices := SEAHeightProgramSemantics.budget_congr (runtime csharp p) (runtime false p) rfl rfl code 6 (fun _ => bits)
  rw [heights,prices] at body
  exact body

theorem execute_total (csharp : Bool) (p : Nat) (op : Operation) (simple : allowed op=true)
    (left right : Int) (state : Unit) : ∃ answer, ((runtime csharp p).execute op left right state).value=some answer := by
  cases op <;> simp only [allowed] at simple
  all_goals first | contradiction | exact ⟨_,rfl⟩

theorem returns (csharp : Bool) (p : Nat) (input : Environment) :
    ∃ answer, (compute csharp p input ()).value=some answer := by
  apply SEAHeightProgramTotal.run_total
  intro instruction member left right state
  exact execute_total csharp p instruction.operation ((List.all_eq_true.mp code_allowed) instruction member) left right state

theorem returned_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (input answer : Environment)
    (returned : (compute csharp p input ()).value=some answer) (register : Nat) (member : register∈outputs) :
    0 ≤ answer register ∧ answer register<p := by
  obtain ⟨after,instruction,selected,operation⟩ := outputs_normalized register member
  have law : ∀ op : Operation, op=.normalize → ∀ left right state value,
      ((runtime csharp p).execute op left right state).value=some value → 0 ≤ value ∧ value<p := by
    intro op same left right state value found
    subst op
    change some (SEAFieldScalarWork.normalize csharp p left)=some value at found
    cases Option.some.inj found
    exact SEAFieldScalarWork.normalize_canonical csharp p positive left
  have result := SEAHeightProgramPositions.returned_selected (runtime csharp p) (fun op => op=.normalize)
    (fun value => 0 ≤ value ∧ value<p) law code 6 (register-6) input answer () instruction selected operation returned
  simpa only [Nat.add_sub_of_le after] using result

theorem returned_bits (csharp : Bool) (p bits : Nat) (positive : 0<p)
    (input answer : Environment) (bounded : Within (fun _ => bits) input)
    (returned : (compute csharp p input ()).value=some answer) (register : Nat) (member : register∈outputs) :
    (answer register).natAbs.size ≤ p.size := by
  have valid := ((complete_bounded csharp p bits positive input bounded).2 () True.intro).2 answer returned register
  simpa only [output_heights p bits register member] using valid

theorem original_registers_preserved (csharp : Bool) (p : Nat) (input answer : Environment)
    (returned : (compute csharp p input ()).value=some answer) : ∀ i<6, answer i=input i :=
  old_registers (runtime csharp p) code 6 input answer () returned

theorem returned_field_program (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (input answer : Environment)
    (returned : (compute csharp p input ()).value=some answer) :
    (fun i => (answer i : ZMod p))=SEAHeightProgramSemantics.evaluate
      (SEAClassicRawSemantics.mathematical p []) code 6 (fun i => (input i : ZMod p)) :=
  SEAHeightProgramSemantics.run_decodes (runtime csharp p) _ _
    (SEAClassicRawSemantics.meaning csharp p 0 0 0 []) code 6 input answer () returned

end Cryptopals.SEAVeluRowPrograms
