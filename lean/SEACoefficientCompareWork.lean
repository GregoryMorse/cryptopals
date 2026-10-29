import SEASeriesReductionWork

set_option autoImplicit false
set_option Elab.async false

/-! Short-circuit comparison of the two actual coefficient buffers.
The arithmetic/control price includes a head comparison and dispatch at
each visited pair, including a mismatching pair. No equality assumption is
needed for the complete cost bound. -/
namespace Cryptopals.SEACoefficientCompareWork

open SchoofCrtStepWork

structure Report where
  equal : Bool
  visited : Nat
  work : Nat

def compare : List Int → List Int → Report
  | [], [] => ⟨true,0,1⟩
  | [], _::_ => ⟨false,0,1⟩
  | _::_, [] => ⟨false,0,1⟩
  | x::xs, y::ys =>
      if x=y then
        let later := compare xs ys
        ⟨later.equal,later.visited+1,charge x y+later.work+4⟩
      else ⟨false,1,charge x y+4⟩

def unitBudget (bits : Nat) : Nat := (2*bits+1)^2+4

def budget (width bits : Nat) : Nat := width*unitBudget bits+1

theorem equal_iff (left right : List Int) : (compare left right).equal=true ↔ left=right := by
  induction left generalizing right with
  | nil => cases right <;> simp [compare]
  | cons x xs ih =>
      cases right with
      | nil => simp [compare]
      | cons y ys =>
          by_cases same : x=y
          · simp only [compare,ite_eq_left same]
            rw [ih]
            simp [same]
          · simp [compare,same]

theorem visited_bound (left right : List Int) :
    (compare left right).visited ≤ min left.length right.length := by
  induction left generalizing right with
  | nil => cases right <;> simp [compare]
  | cons x xs ih =>
      cases right with
      | nil => simp [compare]
      | cons y ys =>
          have before := ih ys
          simp only [compare,List.length_cons]
          split <;> dsimp only <;> omega

theorem equal_visits (values : List Int) : (compare values values).visited=values.length := by
  induction values with
  | nil => rfl
  | cons x xs ih => simp [compare,ih]

theorem complete_cost (left right : List Int) (bits : Nat)
    (hl : SEASeriesReductionWork.Bounded left bits)
    (hr : SEASeriesReductionWork.Bounded right bits) :
    (compare left right).work ≤ budget (min left.length right.length) bits := by
  induction left generalizing right with
  | nil => cases right <;> simp [compare,budget]
  | cons x xs ih =>
      cases right with
      | nil => simp [compare,budget]
      | cons y ys =>
          have hx := hl x (by simp)
          have hy := hr y (by simp)
          have head := charge_bound x y bits hx hy
          have rest := ih ys (fun z hz => hl z (by simp [hz])) (fun z hz => hr z (by simp [hz]))
          have lengths : min (x::xs).length (y::ys).length=min xs.length ys.length+1 := by simp
          rw [lengths,budget,Nat.add_mul,Nat.one_mul]
          simp only [compare]
          split <;> dsimp only
          · unfold budget unitBudget at *; omega
          · unfold unitBudget; omega

theorem width_cost (left right : List Int) (width bits : Nat)
    (hl : SEASeriesReductionWork.Bounded left bits)
    (hr : SEASeriesReductionWork.Bounded right bits)
    (within : min left.length right.length ≤ width) :
    (compare left right).work ≤ budget width bits := by
  have done := complete_cost left right bits hl hr
  have scaled := Nat.mul_le_mul_right (unitBudget bits) within
  unfold budget at *
  omega

theorem mismatch_stops (x y : Int) (xs ys : List Int) (different : x≠y) :
    compare (x::xs) (y::ys)=⟨false,1,charge x y+4⟩ := by
  simp only [compare,ite_eq_right different]

end Cryptopals.SEACoefficientCompareWork
