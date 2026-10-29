import SEAFieldScalarWork

set_option autoImplicit false

/-! Unreduced integer powers in the classic target formulas. The explicit
multiplication route supplies a value, every reached operand bound and a
complete bit-work allowance. Fixed host powers are reference evaluations
of this same mathematical operation. -/
namespace Cryptopals.SEARawIntegerPowerWork

open SchoofCrtStepWork SEAFieldScalarWork

def compute (value : Int) : Nat → Report
  | 0 => ⟨1,1⟩
  | exponent+1 =>
      let before := compute value exponent
      ⟨before.value*value,before.work+charge before.value value+1⟩

def height (bits exponent : Nat) : Nat := exponent*bits+1
def roundBudget (bits exponent : Nat) : Nat := (2*((exponent+1)*(bits+1))+1)^2+1
def budget (bits exponent : Nat) : Nat := 1+exponent*roundBudget bits exponent

theorem value_exact (value : Int) (exponent : Nat) : (compute value exponent).value=value^exponent := by
  induction exponent with
  | zero => simp [compute]
  | succ exponent ih =>
      change (compute value exponent).value*value=value^(exponent+1)
      rw [ih,pow_succ]

theorem output_height (value : Int) (bits exponent : Nat) (bounded : value.natAbs.size≤bits) :
    (compute value exponent).value.natAbs.size≤height bits exponent := by
  induction exponent with
  | zero => simp [compute,height]
  | succ exponent ih =>
      have product := signed_product_bits (compute value exponent).value value (height bits exponent) bits ih bounded
      change ((compute value exponent).value*value).natAbs.size≤_
      exact product.trans (by simp [height,Nat.add_mul,Nat.add_assoc,Nat.add_comm])

theorem round_budget_mono (bits left right : Nat) (within : left≤right) :
    roundBudget bits left≤roundBudget bits right := by
  unfold roundBudget
  gcongr

theorem budget_mono (left right exponent : Nat) (within : left≤right) :
    budget left exponent≤budget right exponent := by
  unfold budget roundBudget
  gcongr

theorem complete_cost (value : Int) (bits exponent : Nat) (bounded : value.natAbs.size≤bits) :
    (compute value exponent).work≤budget bits exponent := by
  induction exponent with
  | zero => simp [compute,budget]
  | succ exponent ih =>
      have previous := output_height value bits exponent bounded
      have bound : height bits exponent≤(exponent+1+1)*(bits+1) := by
        simp only [height,Nat.add_mul,Nat.mul_add,Nat.mul_one]
        omega
      have input : bits≤(exponent+1+1)*(bits+1) := by
        simp only [Nat.add_mul,Nat.mul_add,Nat.mul_one]
        omega
      have paid := charge_bound (compute value exponent).value value ((exponent+1+1)*(bits+1))
        (previous.trans bound) (bounded.trans input)
      have monotone := round_budget_mono bits exponent (exponent+1) (by omega)
      have before : (compute value exponent).work≤1+exponent*roundBudget bits (exponent+1) :=
        ih.trans (Nat.add_le_add_left (Nat.mul_le_mul_left exponent monotone) 1)
      have current : charge (compute value exponent).value value+1≤roundBudget bits (exponent+1) := by
        unfold roundBudget
        omega
      change (compute value exponent).work+charge (compute value exponent).value value+1≤_
      have total := Nat.add_le_add before current
      unfold budget
      rw [Nat.add_mul,Nat.one_mul]
      omega

theorem every_prefix (value : Int) (bits exponent : Nat) (bounded : value.natAbs.size≤bits) :
    ∀ stage≤exponent, (compute value stage).value.natAbs.size≤height bits exponent ∧
      (compute value stage).work≤budget bits exponent := by
  intro stage within
  have size := output_height value bits stage bounded
  have work := complete_cost value bits stage bounded
  have price := round_budget_mono bits stage exponent within
  constructor
  · exact size.trans (by unfold height; exact Nat.add_le_add_right (Nat.mul_le_mul_right bits within) 1)
  · unfold budget at work ⊢
    exact work.trans (Nat.add_le_add_left (Nat.mul_le_mul within price) 1)

end Cryptopals.SEARawIntegerPowerWork
