import SEASeriesReductionWork

set_option autoImplicit false

/-! Eager source-order `any(nonzero)` with a paid rejecting cell.  An
accepted scan also pays its final exhausted-iterator test.  No successful
residual check is assumed in the cost or first-failure theorems. -/
namespace Cryptopals.SEAEtaResidualScan

open SEASeriesReductionWork SchoofCrtStepWork

def cellCost (value : Int) : Nat := charge value 0+value.natAbs.size+5
def cellBudget (bits : Nat) : Nat := (2*bits+1)^2+bits+5
def budget (count bits : Nat) : Nat := count*cellBudget bits+1

structure Report where
  first : Option Nat
  checked : Nat
  work : Nat

def run : List Int → Nat → Report
  | [],_ => ⟨none,0,1⟩
  | value::rest,start =>
      if value=0 then
        let later := run rest (start+1)
        ⟨later.first,later.checked+1,cellCost value+later.work⟩
      else ⟨some start,1,cellCost value⟩

theorem cell_cost (value : Int) (bits : Nat) (bounded : value.natAbs.size ≤ bits) :
    cellCost value ≤ cellBudget bits := by
  have charged := charge_bound value 0 bits bounded (by simp)
  unfold cellCost cellBudget
  omega

theorem checked_le_length (values : List Int) (start : Nat) :
    (run values start).checked ≤ values.length := by
  induction values generalizing start with
  | nil => simp only [run,List.length_nil,le_refl]
  | cons value rest ih =>
      rw [run]
      split
      · have := ih (start+1)
        simp only [List.length_cons]
        omega
      · simp only [List.length_cons]
        omega

theorem complete_cost (values : List Int) (start bits : Nat) (bounded : Bounded values bits) :
    (run values start).work ≤ budget values.length bits := by
  induction values generalizing start with
  | nil => simp only [run,budget,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons value rest ih =>
      have first := cell_cost value bits (bounded value List.mem_cons_self)
      have tail : Bounded rest bits := fun x member => bounded x (List.mem_cons_of_mem value member)
      have later := ih (start+1) tail
      rw [run]
      split <;> dsimp only <;>
        simp only [budget,List.length_cons,Nat.add_mul,Nat.one_mul] at * <;> omega

theorem accepted_iff (values : List Int) (start : Nat) :
    (run values start).first=none ↔ ∀ value∈values,value=0 := by
  induction values generalizing start with
  | nil => simp only [run,List.not_mem_nil,false_implies,forall_const]
  | cons value rest ih =>
      by_cases zero : value=0
      · rw [run,ite_eq_left zero]
        constructor
        · intro accepted x member
          rcases List.mem_cons.mp member with rfl|member
          · exact zero
          · exact (ih (start+1)).mp accepted x member
        · intro all
          exact (ih (start+1)).mpr (fun x member => all x (List.mem_cons_of_mem value member))
      · rw [run,ite_eq_right zero]
        constructor
        · intro impossible
          contradiction
        · intro all
          exact False.elim (zero (all value List.mem_cons_self))

theorem all_zero_checked (values : List Int) (start : Nat) (all : ∀ value∈values,value=0) :
    (run values start).checked=values.length := by
  induction values generalizing start with
  | nil => rfl
  | cons value rest ih =>
      have zero := all value List.mem_cons_self
      have tail := ih (start+1) (fun x member => all x (List.mem_cons_of_mem value member))
      simp only [run,zero,ite_true,List.length_cons]
      exact congrArg (·+1) tail

theorem all_zero_work (values : List Int) (start : Nat) (all : ∀ value∈values,value=0) :
    (run values start).work=(values.map cellCost).sum+1 := by
  induction values generalizing start with
  | nil => rfl
  | cons value rest ih =>
      have zero := all value List.mem_cons_self
      have tail := ih (start+1) (fun x member => all x (List.mem_cons_of_mem value member))
      simp only [run,zero,ite_true,List.map_cons,List.sum_cons]
      rw [tail]
      omega

theorem rejected_prefix (before after : List Int) (value : Int) (start : Nat)
    (zeros : ∀ x∈before,x=0) (nonzero : value≠0) :
    (run (before++value::after) start).first=some (start+before.length) ∧
    (run (before++value::after) start).checked=before.length+1 ∧
    (run (before++value::after) start).work=(before.map cellCost).sum+cellCost value := by
  induction before generalizing start with
  | nil => simp only [List.nil_append,run,nonzero,ite_false,List.length_nil,Nat.add_zero,
      List.map_nil,List.sum_nil,Nat.zero_add,and_self]
  | cons x rest ih =>
      have zero := zeros x List.mem_cons_self
      have later := ih (start+1) (fun y member => zeros y (List.mem_cons_of_mem x member))
      have index : start+1+rest.length=start+(rest.length+1) := by omega
      simp only [List.cons_append,run,zero,ite_true,List.length_cons,List.map_cons,List.sum_cons]
      exact ⟨later.1.trans (congrArg some index),by omega,by omega⟩

theorem rejected_split (values : List Int) (start index : Nat)
    (rejected : (run values start).first=some index) :
    ∃ before value after, values=before++value::after ∧
      (∀ x∈before,x=0) ∧ value≠0 ∧ index=start+before.length := by
  induction values generalizing start with
  | nil => simp only [run] at rejected; contradiction
  | cons value rest ih =>
      by_cases zero : value=0
      · have next : (run rest (start+1)).first=some index := by
          simpa only [run,zero,ite_true] using rejected
        obtain ⟨before,bad,after,equal,zeros,nonzero,position⟩ := ih (start+1) next
        refine ⟨value::before,bad,after,?_,?_,nonzero,?_⟩
        · simp only [List.cons_append,equal]
        · intro x member
          rcases List.mem_cons.mp member with rfl|member
          · exact zero
          · exact zeros x member
        · simp only [List.length_cons]
          omega
      · have position : start=index := by
          exact Option.some.inj (by simpa only [run,zero,ite_false] using rejected)
        refine ⟨[],value,rest,rfl,?_,zero,?_⟩
        · simp
        · simp only [List.length_nil,Nat.add_zero]
          exact position.symm

theorem rejected_inside (values : List Int) (start index : Nat)
    (rejected : (run values start).first=some index) : start ≤ index ∧ index<start+values.length := by
  obtain ⟨before,value,after,equal,_,_,position⟩ := rejected_split values start index rejected
  rw [equal,List.length_append,List.length_cons] at *
  omega

theorem rejected_checked (values : List Int) (start index : Nat)
    (rejected : (run values start).first=some index) : (run values start).checked=index-start+1 := by
  obtain ⟨before,value,after,equal,zeros,nonzero,position⟩ := rejected_split values start index rejected
  have counted := (rejected_prefix before after value start zeros nonzero).2.1
  rw [← equal] at counted
  omega

private theorem append_head (before after : List Int) (value : Int) :
    (before++value::after).getD before.length 0=value := by
  induction before with
  | nil => rfl
  | cons x rest ih => simpa only [List.cons_append,List.length_cons,List.getD_cons_succ] using ih

private theorem append_before (before after : List Int) (n : Nat) (inside : n<before.length) :
    (before++after).getD n 0=before.getD n 0 := by
  induction before generalizing n with
  | nil => simp only [List.length_nil] at inside; omega
  | cons x rest ih =>
      cases n with
      | zero => rfl
      | succ n =>
          simp only [List.cons_append,List.getD_cons_succ]
          exact ih n (by simpa only [List.length_cons,Nat.add_lt_add_iff_right] using inside)

theorem rejected_value (values : List Int) (start index : Nat)
    (rejected : (run values start).first=some index) : values.getD (index-start) 0≠0 := by
  obtain ⟨before,value,after,equal,_,nonzero,position⟩ := rejected_split values start index rejected
  have offset : index-start=before.length := by omega
  rw [offset,equal,append_head]
  exact nonzero

theorem rejected_previous_zero (values : List Int) (start index n : Nat)
    (rejected : (run values start).first=some index) (earlier : n < index-start) : values.getD n 0=0 := by
  obtain ⟨before,value,after,equal,zeros,_,position⟩ := rejected_split values start index rejected
  have inside : n<before.length := by omega
  rw [equal,append_before before (value::after) n inside,List.getD_eq_getElem _ _ inside]
  exact zeros _ (List.getElem_mem inside)

end Cryptopals.SEAEtaResidualScan
