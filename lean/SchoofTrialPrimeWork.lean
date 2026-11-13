import SchoofTrialPrimeMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Original-input all-outcome arithmetic cost. Both source guard
schedules, first failed remainder, increments and final guard are paid.
The bound uses original bit size and square root, never a successful
transcript or an observed favorable factor. -/
namespace Cryptopals.SchoofTrialPrimeWork

open SchoofTrialPrimeProgram EuclideanWorkBound

def guardBudget (bits : Nat) : Nat := (2*bits+3)^2+(3*bits+3)^2+3
def remainderBudget (bits : Nat) : Nat := (2*bits+3)^2+3
def incrementBudget (bits : Nat) : Nat := (bits+3)^2+2
def unitBudget (bits : Nat) : Nat := guardBudget bits+remainderBudget bits+incrementBudget bits+4

def budget (value : Int) : Nat :=
  rawGuardCost value+(value.toNat.sqrt+2)*unitBudget value.toNat.size+3

theorem fee_bound (left right leftBits rightBits : Nat)
    (hl : left.size ≤ leftBits) (hr : right.size ≤ rightBits) :
    divisionCharge left right ≤ (leftBits+rightBits+1)^2 := by
  unfold divisionCharge
  nlinarith

theorem product_bits (left right leftBits rightBits : Nat)
    (hl : left.size ≤ leftBits) (hr : right.size ≤ rightBits) :
    (left*right).size ≤ leftBits+rightBits := by
  apply Nat.size_le.mpr
  rw [pow_add]
  exact (Nat.mul_le_mul_left left (Nat.le_of_lt (Nat.size_le.mp hr))).trans_lt
    (Nat.mul_lt_mul_of_pos_right (Nat.size_le.mp hl) (by positivity))

theorem cursor_bits (value divisor : Nat) (within : divisor ≤ value+1) : divisor.size ≤ value.size+1 := by
  have below := Nat.lt_size_self value
  have positive : 0 < 2^value.size := by positivity
  apply Nat.size_le.mpr
  rw [Nat.pow_succ]
  omega

theorem guard_complete_cost (csharp : Bool) (value divisor : Nat) (within : divisor ≤ value+1) :
    guardCost csharp value divisor ≤ guardBudget value.size := by
  have bits := cursor_bits value divisor within
  have product := product_bits divisor divisor (value.size+1) (value.size+1) bits bits
  have quotient := Nat.size_le_size (Nat.div_le_self value divisor)
  have division := fee_bound value divisor (value.size+1) (value.size+1) (by omega) bits
  have comparison := fee_bound divisor (value/divisor) (value.size+1) (2*value.size+1) bits (by omega)
  have multiplication := fee_bound divisor divisor (value.size+1) (value.size+1) bits bits
  have productComparison := fee_bound (divisor*divisor) value ((value.size+1)+(value.size+1)) value.size product (Nat.le_refl _)
  have twice : value.size+1+(value.size+1)+1 = 2*value.size+3 := by omega
  have thrice : value.size+1+(value.size+1)+value.size+1 = 3*value.size+3 := by omega
  have mixed : value.size+1+(2*value.size+1)+1 = 3*value.size+3 := by omega
  rw [twice] at division multiplication
  rw [thrice] at productComparison
  rw [mixed] at comparison
  cases csharp <;> simp only [guardCost, guardBudget, Bool.false_eq_true, ite_false, ite_true] <;> omega

theorem remainder_complete_cost (value divisor : Nat) (within : divisor ≤ value+1) :
    remainderCost value divisor ≤ remainderBudget value.size := by
  have fee := fee_bound value divisor (value.size+1) (value.size+1) (by omega) (cursor_bits value divisor within)
  have twice : value.size+1+(value.size+1)+1 = 2*value.size+3 := by omega
  rw [twice] at fee
  dsimp only [remainderCost, remainderBudget]
  omega

theorem increment_complete_cost (value divisor : Nat) (within : divisor ≤ value+1) :
    incrementCost divisor ≤ incrementBudget value.size := by
  have fee := fee_bound divisor 1 (value.size+1) 1 (cursor_bits value divisor within) (by decide)
  dsimp only [incrementCost, incrementBudget]
  nlinarith

attribute [local irreducible] guardBudget remainderBudget incrementBudget

theorem loop_complete_cost (csharp : Bool) (value divisor : Nat) (two : 2 ≤ divisor)
    (within : divisor ≤ value.sqrt+1) :
    (loop csharp value divisor two).work ≤ (value.sqrt+2-divisor)*unitBudget value.size := by
  have cursor : divisor ≤ value+1 := by have root := Nat.sqrt_le_self value; omega
  have checked := guard_complete_cost csharp value divisor cursor
  have reduced := remainder_complete_cost value divisor cursor
  have incremented := increment_complete_cost value divisor cursor
  rw [loop]
  dsimp only
  split
  · rename_i running
    have root := (active_iff csharp value divisor (by omega)).mp running
    have potential : value.sqrt+2-divisor = (value.sqrt+2-(divisor+1))+1 := by omega
    rw [potential, Nat.add_mul, Nat.one_mul]
    split
    · dsimp only [unitBudget]
      omega
    · have later := loop_complete_cost csharp value (divisor+1) (by omega) (by omega)
      dsimp only [unitBudget] at later ⊢
      omega
  · rename_i stopped
    have root : ¬ divisor ≤ value.sqrt := (active_iff csharp value divisor (by omega)).not.mp stopped
    have potential : value.sqrt+2-divisor = 1 := by omega
    rw [potential, Nat.one_mul]
    dsimp only [unitBudget]
    omega
termination_by value+1-divisor
decreasing_by have bound := active_le_value csharp value divisor two (by assumption); omega

theorem complete_cost (csharp : Bool) (value : Int) : (compute csharp value).work ≤ budget value := by
  unfold compute
  dsimp only
  split
  · dsimp only [budget]
    omega
  · rename_i large
    have positive : 0 < value.toNat := by omega
    have root := Nat.sqrt_pos.mpr positive
    have loopCost := loop_complete_cost csharp value.toNat 2 (by decide) (by omega)
    have widen := Nat.mul_le_mul_right (unitBudget value.toNat.size) (show value.toNat.sqrt+2-2 ≤ value.toNat.sqrt+2 by omega)
    dsimp only [budget]
    omega

end Cryptopals.SchoofTrialPrimeWork
