import SEAKernelNormalizeWork

set_option autoImplicit false
set_option Elab.async false

/-! The literal early-stopping residual-zero scan. A rejecting head is
tested and paid once, and the tail is skipped. Complete prices depend on
the original buffer length and operand envelope, never on a passed scan. -/
namespace Cryptopals.SEAKernelZeroScan

structure Report where
  allZero : Bool
  work : Nat
  checks : Nat

def scan : List Int → Report
  | [] => ⟨true,1,0⟩
  | value::rest =>
      if value=0 then
        let later := scan rest
        ⟨later.allZero,SchoofCrtStepWork.charge value 0+later.work+3,later.checks+1⟩
      else ⟨false,SchoofCrtStepWork.charge value 0+3,1⟩

def stepBudget (bits : Nat) : Nat := (2*bits+1)^2+3

def budget (length bits : Nat) : Nat := length*stepBudget bits+1

theorem true_iff (values : List Int) : (scan values).allZero=true ↔ ∀ value∈values,value=0 := by
  induction values with
  | nil => simp [scan]
  | cons value rest ih =>
    by_cases zero : value=0
    · simp only [scan,ite_eq_left zero]
      rw [ih]
      simp [zero]
    · simp [scan,zero]

theorem head_cost (value : Int) (bits : Nat) (within : value.natAbs.size ≤ bits) :
    SchoofCrtStepWork.charge value 0+3 ≤ stepBudget bits := by
  have price := SchoofCrtStepWork.charge_bound value 0 bits within (by simp)
  unfold stepBudget
  omega

theorem complete_cost (values : List Int) (bits : Nat) (bounded : SEASeriesReductionWork.Bounded values bits) :
    (scan values).work ≤ budget values.length bits := by
  induction values with
  | nil => simp [scan,budget]
  | cons value rest ih =>
    have head := head_cost value bits (bounded value List.mem_cons_self)
    have later := ih (fun x member => bounded x (List.mem_cons_of_mem value member))
    rw [scan]
    split <;> dsimp only <;> simp only [budget,List.length_cons,Nat.add_mul,Nat.one_mul] at * <;> omega

theorem checks_bound (values : List Int) : (scan values).checks ≤ values.length := by
  induction values with
  | nil => rfl
  | cons value rest ih => rw [scan]; split <;> dsimp only <;> simp only [List.length_cons] <;> omega

theorem zero_checks_exact (values : List Int) (zero : ∀ value∈values,value=0) : (scan values).checks=values.length := by
  induction values with
  | nil => rfl
  | cons value rest ih =>
    have head := zero value List.mem_cons_self
    have later := ih (fun x member => zero x (List.mem_cons_of_mem value member))
    simp only [scan,ite_eq_left head,List.length_cons,later]

theorem rejecting_head (value : Int) (rest : List Int) (nonzero : value≠0) :
    scan (value::rest)=⟨false,SchoofCrtStepWork.charge value 0+3,1⟩ := by
  simp only [scan,ite_eq_right nonzero]

end Cryptopals.SEAKernelZeroScan
