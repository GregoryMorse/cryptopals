import SEARawIntegerPowerWork
import SEAFieldInverseWork
import SEAFieldPowerWork
import SEAElkiesPartialWork
import SEAClassicRawSyntax

set_option autoImplicit false
set_option maxHeartbeats 1500000

/-! Actual unreduced scalar operations in the classic target route.
Every budget uses original input envelopes. Inverse rejection retains the
complete manual Euclidean work; partials retain unreduced falling products.
No prime-field assumption is needed for the height/cost contracts. -/
namespace Cryptopals.SEAClassicRawWork

open SchoofCrtStepWork SEAFieldScalarWork SEAStateResult

abbrev Operation := SEAClassicRawSyntax.Operation

def height (p : Nat) : Operation → Nat → Nat → Nat
  | .constant n,_,_ => n.natAbs.size
  | .neg,left,_ => left
  | .add,left,right | .sub,left,right => max left right+1
  | .mul,left,right => left+right
  | .integerPower exponent,left,_ => SEARawIntegerPowerWork.height left exponent
  | _,_,_ => p.size

def price (p bits rows columns : Nat) : Operation → Nat → Nat → Nat
  | .constant n,_,_ => n.natAbs.size+1
  | .neg,left,_ => (2*left+1)^2+1
  | .add,left,right | .sub,left,right | .mul,left,right => (2*(left+right+1)+1)^2+1
  | .normalize,left,_ => normalizeBudget p left+1
  | .inverse,left,_ => SEAFieldInverseWork.budget p left+1
  | .integerPower exponent,left,_ => SEARawIntegerPowerWork.budget left exponent+1
  | .modularPower exponent,left,_ => SEAFieldPowerWork.budget p left exponent.size+1
  | .quotientPower divisor,left,_ => SEAFieldPowerWork.budget p left (12/divisor).size+charge 12 divisor+2
  | .partialDerivative dx dy,left,right => SEAElkiesPartialWork.budget false p bits left right rows columns dx dy+1

def execute (csharp : Bool) (p : Nat) (input : List (List Int)) (op : Operation) (left right : Int) : Action Int Unit :=
  fun state => match op with
  | .constant n => ⟨some n,state,n.natAbs.size+1⟩
  | .neg => ⟨some (-left),state,charge left 0+1⟩
  | .add => ⟨some (left+right),state,charge left right+1⟩
  | .sub => ⟨some (left-right),state,charge left right+1⟩
  | .mul => ⟨some (left*right),state,charge left right+1⟩
  | .normalize => ⟨some (normalize csharp p left),state,normalizeCost csharp p left+1⟩
  | .inverse =>
      let done := SEAFieldInverseWork.compute csharp p left
      ⟨done.value,state,done.work+1⟩
  | .integerPower exponent =>
      let done := SEARawIntegerPowerWork.compute left exponent
      ⟨some done.value,state,done.work+1⟩
  | .modularPower exponent =>
      let done := SEAFieldPowerWork.compute csharp p left exponent
      ⟨some done.value,state,done.cost+1⟩
  | .quotientPower divisor =>
      if divisor=0 then ⟨none,state,charge 12 divisor+2⟩ else
        let done := SEAFieldPowerWork.compute csharp p left (12/divisor)
        ⟨some done.value,state,done.cost+charge 12 divisor+2⟩
  | .partialDerivative dx dy =>
      let done := SEAElkiesPartialWork.compute false csharp p left right dx dy input
      ⟨some done.value,state,done.work+1⟩

theorem returned_height (csharp : Bool) (p : Nat) (positive : 0<p) (input : List (List Int))
    (op : Operation) (left right : Int) (leftBits rightBits : Nat)
    (hl : left.natAbs.size≤leftBits) (hr : right.natAbs.size≤rightBits) (state : Unit) (answer : Int)
    (returned : (execute csharp p input op left right state).value=some answer) :
    answer.natAbs.size≤height p op leftBits rightBits := by
  cases op with
  | inverse =>
      exact canonical_bits answer p p.size
        (SEAFieldInverseWork.returned_canonical csharp p left answer returned).2 (Nat.le_refl _)
  | constant n => cases Option.some.inj returned; exact Nat.le_refl _
  | neg => cases Option.some.inj returned; simpa only [height,Int.natAbs_neg] using hl
  | add =>
      cases Option.some.inj returned
      exact sum_bits left right (max leftBits rightBits) (hl.trans (Nat.le_max_left _ _)) (hr.trans (Nat.le_max_right _ _))
  | sub =>
      cases Option.some.inj returned
      simpa only [height,sub_eq_add_neg] using sum_bits left (-right) (max leftBits rightBits) (hl.trans (Nat.le_max_left _ _))
        (by simpa only [Int.natAbs_neg] using hr.trans (Nat.le_max_right leftBits rightBits))
  | mul => cases Option.some.inj returned; exact signed_product_bits left right leftBits rightBits hl hr
  | normalize => cases Option.some.inj returned; exact normalize_bits csharp p positive left
  | integerPower exponent => cases Option.some.inj returned; exact SEARawIntegerPowerWork.output_height left leftBits exponent hl
  | modularPower exponent => cases Option.some.inj returned; exact SEAFieldPowerWork.compute_bits csharp p positive left exponent
  | quotientPower divisor =>
      simp only [execute] at returned
      split at returned
      · contradiction
      · cases Option.some.inj returned
        exact SEAFieldPowerWork.compute_bits csharp p positive left (12/divisor)
  | partialDerivative dx dy =>
      cases Option.some.inj returned
      exact canonical_bits _ p p.size (SEAElkiesPartialWork.result_canonical false csharp p positive left right dx dy input) (Nat.le_refl _)

theorem complete_cost (csharp : Bool) (p bits columns : Nat) (positive : 0<p) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) (op : Operation)
    (left right : Int) (leftBits rightBits : Nat)
    (hl : left.natAbs.size≤leftBits) (hr : right.natAbs.size≤rightBits) (state : Unit) :
    (execute csharp p input op left right state).cost≤price p bits input.length columns op leftBits rightBits := by
  cases op with
  | constant _ => exact Nat.le_refl _
  | neg =>
      exact Nat.add_le_add_right (charge_bound left 0 leftBits hl (by simp)) 1
  | add | sub | mul =>
      exact Nat.add_le_add_right (charge_bound left right (leftBits+rightBits+1)
        (hl.trans (by omega)) (hr.trans (by omega))) 1
  | normalize => exact Nat.add_le_add_right (normalize_complete_cost csharp p leftBits positive left hl) 1
  | inverse => exact Nat.add_le_add_right (SEAFieldInverseWork.complete_cost csharp p leftBits left hl) 1
  | integerPower exponent => exact Nat.add_le_add_right (SEARawIntegerPowerWork.complete_cost left leftBits exponent hl) 1
  | modularPower exponent => exact Nat.add_le_add_right (SEAFieldPowerWork.complete_cost csharp p leftBits exponent.size exponent positive left hl (Nat.le_refl _)) 1
  | quotientPower divisor =>
      simp only [execute,price]
      split
      · dsimp only
        omega
      · dsimp only
        have paid := SEAFieldPowerWork.complete_cost csharp p leftBits (12/divisor).size (12/divisor) positive left hl (Nat.le_refl _)
        omega
  | partialDerivative dx dy =>
      exact Nat.add_le_add_right (SEAElkiesPartialWork.complete_cost false csharp p bits leftBits rightBits columns dx dy positive left right input bounded hl hr) 1

def arithmetic (csharp : Bool) (p bits rows columns : Nat) (input : List (List Int)) : SEAHeightProgram.Arithmetic Operation Unit where
  execute := execute csharp p input
  height := height p
  price := price p bits rows columns

theorem safe (csharp : Bool) (p bits columns : Nat) (positive : 0<p) (input : List (List Int))
    (bounded : SEAElkiesPartialLayout.InputBounded input columns bits) :
    SEAHeightProgram.Safe (arithmetic csharp p bits input.length columns input) (fun _ => True) := by
  constructor
  intro op left right leftBits rightBits hl hr
  constructor
  · intro state _
    exact complete_cost csharp p bits columns positive input bounded op left right leftBits rightBits hl hr state
  · intro state _
    refine ⟨True.intro,?_⟩
    intro answer returned
    exact returned_height csharp p positive input op left right leftBits rightBits hl hr state answer returned

theorem failed_inverse_work (csharp : Bool) (p : Nat) (input : List (List Int)) (value other : Int) (state : Unit)
    (failed : (SEAFieldInverseWork.compute csharp p value).value=none) :
    execute csharp p input .inverse value other state=⟨none,state,(SEAFieldInverseWork.compute csharp p value).work+1⟩ := by
  simp only [execute,failed]

end Cryptopals.SEAClassicRawWork
