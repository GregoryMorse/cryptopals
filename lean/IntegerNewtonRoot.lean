import Mathlib.Analysis.SpecialFunctions.Pow.NthRootLemmas
import Mathlib.Data.Nat.Size
import IntegerRoots

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.IntegerNewtonRoot

/-- The exact integer update shared by the Python and C# manual routes. -/
def step (value degree estimate : Nat) : Nat :=
  ((degree - 1) * estimate + value / estimate ^ (degree - 1)) / degree

theorem step_upper (value degree estimate : Nat) (positive : 0 < degree) (nonzero : estimate ≠ 0) :
    value < (step value degree estimate + 1) ^ degree := by
  have pred : degree - 1 + 1 = degree := by omega
  have bound := Nat.nthRoot.lt_pow_go_succ_aux (a := value) (b := estimate) (n := degree - 1) nonzero
  simpa only [pred, step, Nat.add_comm] using bound

theorem stopped_lower (value degree estimate : Nat) (positive : 0 < degree)
    (stopped : estimate ≤ step value degree estimate) : estimate ^ degree ≤ value := by
  have scaled := (Nat.le_div_iff_mul_le positive).mp stopped
  have product : estimate * degree = (degree - 1) * estimate + estimate := by
    have pred : degree = degree - 1 + 1 := by omega
    calc
      estimate * degree = degree * estimate := Nat.mul_comm _ _
      _ = (degree - 1 + 1) * estimate := by rw [← pred]
      _ = (degree - 1) * estimate + estimate := by rw [Nat.add_mul, Nat.one_mul]
  change estimate * degree ≤ (degree - 1) * estimate + value / estimate ^ (degree - 1) at scaled
  rw [product] at scaled
  have divided : estimate ≤ value / estimate ^ (degree - 1) := Nat.le_of_add_le_add_left scaled
  have multiplied := Nat.mul_le_of_le_div (estimate ^ (degree - 1)) estimate value divided
  have pred : degree - 1 + 1 = degree := by omega
  simpa only [← pow_succ', pred] using multiplied

structure Report where
  value : Nat
  rounds : Nat

def iterate (value degree estimate : Nat) : Report :=
  let updated := step value degree estimate
  if _smaller : updated < estimate then
    let later := iterate value degree updated
    ⟨later.value, later.rounds + 1⟩
  else ⟨estimate, 1⟩
termination_by estimate

theorem iterate_bounds (value degree estimate : Nat) (positive : 0 < degree)
    (upper : value < (estimate + 1) ^ degree) :
    (iterate value degree estimate).value ^ degree ≤ value ∧
      value < ((iterate value degree estimate).value + 1) ^ degree := by
  induction estimate using Nat.strong_induction_on with
  | h estimate ih =>
      rw [iterate]
      dsimp only
      split
      · rename_i smaller
        exact ih (step value degree estimate) smaller
          (step_upper value degree estimate positive (by omega))
      · rename_i stopped
        exact ⟨stopped_lower value degree estimate positive (by omega), upper⟩

/-- A finite termination cap. No optimal Newton rate is asserted here. -/
theorem iterate_rounds (value degree estimate : Nat) :
    (iterate value degree estimate).rounds ≤ estimate + 1 := by
  induction estimate using Nat.strong_induction_on with
  | h estimate ih =>
      rw [iterate]
      dsimp only
      split
      · rename_i smaller
        change (iterate value degree (step value degree estimate)).rounds + 1 ≤ estimate + 1
        have tail := ih (step value degree estimate) smaller
        omega
      · change 1 ≤ estimate + 1
        omega

def initial (value degree : Nat) : Nat := 2 ^ ((value.size + degree - 1) / degree)

theorem initial_upper (value degree : Nat) (positive : 0 < degree) :
    value < (initial value degree) ^ degree := by
  have remainder := Nat.mod_lt (value.size + degree - 1) positive
  have division := Nat.mod_add_div (value.size + degree - 1) degree
  have exponent : value.size ≤ ((value.size + degree - 1) / degree) * degree := by
    rw [Nat.mul_comm]
    omega
  have growth := (Nat.lt_size_self value).trans_le (Nat.pow_le_pow_right (by decide : 1 ≤ 2) exponent)
  simpa only [initial, pow_mul] using growth

theorem bit_exit_bounds (value degree : Nat) (large : 2 ≤ value) (within : value.size ≤ degree) :
    1 ^ degree ≤ value ∧ value < (1 + 1) ^ degree := by
  have upper := (Nat.lt_size_self value).trans_le (Nat.pow_le_pow_right (by decide : 1 ≤ 2) within)
  simpa only [one_pow, Nat.reduceAdd] using And.intro (by omega : 1 ≤ value) upper

def compute (value degree : Nat) : Report :=
  if value < 2 ∨ degree = 1 then ⟨value, 0⟩
  else if value.size ≤ degree then ⟨1, 0⟩
  else iterate value degree (initial value degree)

theorem compute_bounds (value degree : Nat) (positive : 0 < degree) :
    (compute value degree).value ^ degree ≤ value ∧
      value < ((compute value degree).value + 1) ^ degree := by
  unfold compute
  split
  · rename_i small
    rcases small with small | one
    · rcases (show value = 0 ∨ value = 1 by omega) with rfl | rfl
      · simp [Nat.ne_of_gt positive]
      · have growth := Nat.le_pow (a := 2) positive
        simp only [one_pow, Nat.reduceAdd]
        omega
    · simp [one]
  · split
    · rename_i narrow
      apply bit_exit_bounds value degree (by omega) narrow
    · apply iterate_bounds value degree (initial value degree) positive
      exact (initial_upper value degree positive).trans_le
        (Nat.pow_le_pow_left (Nat.le_succ _) degree)

theorem compute_exact (value degree : Nat) (positive : 0 < degree) :
    (compute value degree).value = Nat.nthRoot degree value := by
  have bounds := compute_bounds value degree positive
  exact (Nat.nthRoot_eq_of_le_of_lt bounds.1 bounds.2).symm

theorem cube_route_agrees (value : Nat) : (compute value 3).value = IntegerRoots.cubeRoot value := by
  have bounds := IntegerRoots.cube_root_bounds value
  exact (compute_exact value 3 (by omega)).trans (Nat.nthRoot_eq_of_le_of_lt bounds.1 bounds.2)

def ceiling (value degree : Nat) : Nat :=
  let root := (compute value degree).value
  if root ^ degree < value then root + 1 else root

theorem ceiling_bounds (value degree : Nat) (positive : 0 < degree) :
    value ≤ (ceiling value degree) ^ degree ∧
      (ceiling value degree = 0 ∨ (ceiling value degree - 1) ^ degree < value) := by
  have bounds := compute_bounds value degree positive
  by_cases strict : (compute value degree).value ^ degree < value
  · simp only [ceiling, strict, ite_true]
    exact ⟨by omega, Or.inr (by simpa using strict)⟩
  · simp only [ceiling, strict, ite_false]
    have equal : (compute value degree).value ^ degree = value := by omega
    refine ⟨by omega, ?_⟩
    by_cases zero : (compute value degree).value = 0
    · exact Or.inl zero
    · right
      have smaller : (compute value degree).value - 1 < (compute value degree).value := by omega
      have strict := Nat.pow_lt_pow_left smaller (Nat.ne_of_gt positive)
      omega

theorem ceiling_le_iff (value degree bound : Nat) (positive : 0 < degree) :
    ceiling value degree ≤ bound ↔ value ≤ bound ^ degree := by
  have bounds := ceiling_bounds value degree positive
  constructor
  · intro smaller
    exact bounds.1.trans (Nat.pow_le_pow_left smaller degree)
  · intro upper
    by_contra larger
    have nonzero : ceiling value degree ≠ 0 := by omega
    have lower := bounds.2.resolve_left nonzero
    have smaller : bound ≤ ceiling value degree - 1 := by omega
    have powered := Nat.pow_le_pow_left smaller degree
    omega

theorem ceiling_eq_of_bounds (value degree bound : Nat) (positive : 0 < degree)
    (lower : (bound - 1) ^ degree < value) (upper : value ≤ bound ^ degree) :
    ceiling value degree = bound := by
  have small := (ceiling_le_iff value degree bound positive).mpr upper
  have above := (ceiling_bounds value degree positive).1
  apply Nat.le_antisymm small
  by_contra larger
  have smaller : ceiling value degree ≤ bound - 1 := by omega
  have powered := Nat.pow_le_pow_left smaller degree
  omega

def checked (value degree : Int) : Option Nat :=
  if 0 ≤ value ∧ 0 < degree then some (compute value.toNat degree.toNat).value else none

theorem checked_rejects (value degree : Int) (invalid : value < 0 ∨ degree ≤ 0) :
    checked value degree = none := by
  have rejected : ¬(0 ≤ value ∧ 0 < degree) := by omega
  simp only [checked, rejected, ite_false]

theorem checked_valid (value degree : Int) (nonnegative : 0 ≤ value) (positive : 0 < degree) :
    ∃ root, checked value degree = some root ∧
      root ^ degree.toNat ≤ value.toNat ∧ value.toNat < (root + 1) ^ degree.toNat := by
  refine ⟨(compute value.toNat degree.toNat).value, ?_, compute_bounds _ _ (by omega)⟩
  simp only [checked, nonnegative, positive, and_self, ite_true]

end Cryptopals.IntegerNewtonRoot
