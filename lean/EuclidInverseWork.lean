import EuclidInverseTrace

set_option autoImplicit false

/-! Elementary bit work for the actual signed-coefficient inverse loop.
Each arithmetic operation has quadratic combined-input-bit charge, with
explicit loop administration. Source quotient/product/subtract updates
and final signed normalization are included; no native timing is claimed. -/
namespace Cryptopals.EuclidInverseWork

open Cryptopals.EuclidCoefficientInvariant
open Cryptopals.EuclidInverseTrace
open Cryptopals.EuclideanWorkBound

def stepCost (state : State) : Nat :=
  let quotient := state.oldR / state.r
  divisionCharge state.oldR state.r +
    divisionCharge quotient state.r +
    divisionCharge state.oldR (quotient * state.r) +
    divisionCharge quotient state.s.natAbs +
    divisionCharge state.oldS.natAbs (((quotient : Int) * state.s).natAbs) +
    state.r.size + 13

def cost (state : State) : Nat :=
  if _zero : state.r = 0 then 1 else stepCost state + cost (next state)
termination_by state.r
decreasing_by exact Nat.mod_lt _ (Nat.pos_of_ne_zero _zero)

def roundBudget (bits : Nat) : Nat := 6 * (2 * bits + 1) ^ 2 + 12
def budget (bits : Nat) : Nat := (2 * bits + 1) * roundBudget bits + 1

theorem state_binary_bounds (modulus : Nat) (state : State) (valid : Valid modulus state)
    (bits : Nat) (within : modulus < 2 ^ bits) :
    state.oldR.size ≤ bits ∧ state.r.size ≤ bits ∧ state.oldS.natAbs.size ≤ bits ∧ state.s.natAbs.size ≤ bits :=
  ⟨Nat.size_le.2 (valid.oldRBound.trans_lt within), Nat.size_le.2 (valid.rBound.trans_lt within),
    Nat.size_le.2 (valid.oldSBound.trans_lt within), Nat.size_le.2 (valid.sBound.trans_lt within)⟩

theorem temporary_binary_bounds (modulus : Nat) (state : State) (valid : Valid modulus state)
    (bits : Nat) (within : modulus < 2 ^ bits) (nonzero : state.r ≠ 0) :
    (state.oldR / state.r).size ≤ bits ∧ (state.oldR / state.r * state.r).size ≤ bits ∧
      (((state.oldR / state.r : Nat) : Int) * state.s).natAbs.size ≤ bits :=
  ⟨Nat.size_le.2 ((quotient_bound modulus state valid).trans_lt within),
    Nat.size_le.2 ((remainder_product_bound modulus state valid).trans_lt within),
    Nat.size_le.2 ((coefficient_product_bound modulus state valid nonzero).trans_lt within)⟩

theorem step_cost_bound (modulus : Nat) (state : State) (valid : Valid modulus state)
    (bits : Nat) (within : modulus < 2 ^ bits) (nonzero : state.r ≠ 0) : stepCost state ≤ roundBudget bits := by
  have oldR := valid.oldRBound.trans_lt within
  have r := valid.rBound.trans_lt within
  have oldS := valid.oldSBound.trans_lt within
  have s := valid.sBound.trans_lt within
  have quotient := (quotient_bound modulus state valid).trans_lt within
  have productR := (remainder_product_bound modulus state valid).trans_lt within
  have productS := (coefficient_product_bound modulus state valid nonzero).trans_lt within
  have first := division_charge_bound state.oldR state.r bits oldR r
  have second := division_charge_bound (state.oldR / state.r) state.r bits quotient r
  have third := division_charge_bound state.oldR (state.oldR / state.r * state.r) bits oldR productR
  have fourth := division_charge_bound (state.oldR / state.r) state.s.natAbs bits quotient s
  have fifth := division_charge_bound state.oldS.natAbs
    ((((state.oldR / state.r : Nat) : Int) * state.s).natAbs) bits oldS productS
  have rSize := Nat.size_le.2 r
  unfold stepCost roundBudget
  dsimp only
  nlinarith

theorem cost_by_steps (modulus : Nat) (state : State) (valid : Valid modulus state)
    (bits : Nat) (within : modulus < 2 ^ bits) :
    cost state ≤ steps state.oldR state.r * roundBudget bits + 1 := by
  rcases state with ⟨oldR, r, oldS, s⟩
  induction r using Nat.strong_induction_on generalizing oldR oldS s with
  | h r ih =>
      rw [cost]
      split
      next zero =>
        change r = 0 at zero
        change 1 ≤ steps oldR r * roundBudget bits + 1
        rw [zero, steps_zero]
        omega
      next nonzero =>
        have later := ih (oldR % r) (Nat.mod_lt _ (Nat.pos_of_ne_zero nonzero)) r s
          (oldS - ((oldR / r : Nat) : Int) * s) (next_valid modulus _ valid nonzero)
        have charge := step_cost_bound modulus _ valid bits within nonzero
        change stepCost _ + cost (next _) ≤ steps oldR r * roundBudget bits + 1
        rw [steps_next oldR r nonzero]
        dsimp only [next] at *
        nlinarith

theorem cost_binary_bound (modulus : Nat) (state : State) (valid : Valid modulus state)
    (bits : Nat) (within : modulus < 2 ^ bits) : cost state ≤ budget bits := by
  have counted := cost_by_steps modulus state valid bits within
  have length := steps_binary_bound state.oldR state.r bits (valid.rBound.trans_lt within)
  have multiplied := Nat.mul_le_mul_right (roundBudget bits) length
  unfold budget
  omega

theorem budget_cubic (bits : Nat) : budget bits = 6 * (2 * bits + 1) ^ 3 + 12 * (2 * bits + 1) + 1 := by
  unfold budget roundBudget
  ring

theorem initial_cost (value modulus bits : Nat) (positive : 0 < modulus) (within : modulus < 2 ^ bits) :
    cost (initial value modulus) ≤ budget bits :=
  cost_binary_bound modulus _ (initial_valid value modulus positive) bits within

def wrapperCost (value modulus : Nat) : Nat :=
  divisionCharge value modulus + cost (initial value modulus) +
    2 * divisionCharge (terminal (initial value modulus)).oldS.natAbs modulus +
    3 * (modulus.size + 1) + 20

def inverseBudget (bits : Nat) : Nat := budget bits + 3 * (2 * bits + 1) ^ 2 + 3 * (bits + 1) + 20

theorem wrapper_cost_bound (value modulus bits : Nat) (positive : 0 < modulus)
    (valueBound : value ≤ modulus) (within : modulus < 2 ^ bits) : wrapperCost value modulus ≤ inverseBudget bits := by
  have first := division_charge_bound value modulus bits (valueBound.trans_lt within) within
  have resultBound := (terminal_valid modulus _ (initial_valid value modulus positive)).oldSBound
  have last := division_charge_bound (terminal (initial value modulus)).oldS.natAbs modulus bits
    (resultBound.trans_lt within) within
  have middle := initial_cost value modulus bits positive within
  have modulusSize := Nat.size_le.2 within
  unfold wrapperCost inverseBudget
  omega

theorem initial_trace_binary_bounds (value modulus bits : Nat) (positive : 0 < modulus) (within : modulus < 2 ^ bits) :
    ∀ state ∈ trace (initial value modulus),
      state.oldR.size ≤ bits ∧ state.r.size ≤ bits ∧ state.oldS.natAbs.size ≤ bits ∧ state.s.natAbs.size ≤ bits := by
  intro state member
  exact state_binary_bounds modulus state (trace_valid modulus _ (initial_valid value modulus positive) state member) bits within

end Cryptopals.EuclidInverseWork
