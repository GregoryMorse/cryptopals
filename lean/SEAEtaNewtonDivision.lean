import SEASeriesDivisionWork

set_option autoImplicit false

/-! Eager ascending Newton coefficient division. Accepted prefix values and
costs survive a later inexact/nonunit rejection. No later cell is divided.
Capacity-copy allowances cover ordinary growing-array collection without
assuming constant amortized append or verifying a library implementation. -/
namespace Cryptopals.SEAEtaNewtonDivision

open SchoofCrtStepWork SEASeriesReductionWork

structure Report where
  values : List Int
  failure : Option Nat
  checked : Nat
  work : Nat

def cellCost (context : Context) (value : Int) (divisor capacity index : Nat) : Nat :=
  value.natAbs.size+1+SEASeriesDivisionWork.cost context (-value) divisor+
    capacity+charge index 1+6

def cellBudget (context : Context) (capacity inputBits divisorBits : Nat) : Nat :=
  inputBits+1+SEASeriesDivisionWork.budget context inputBits divisorBits+
    capacity+(2*(capacity.size+1)+1)^2+6

def run (context : Context) (capacity divisor : Nat) : List Int → Nat → Report
  | [], _ => ⟨[],none,0,1⟩
  | value::rest, index =>
      match SEASeriesDivisionWork.compute context (-value) divisor with
      | none => ⟨[],some index,1,cellCost context value divisor capacity index+1⟩
      | some answer =>
          let later := run context capacity divisor rest (index+1)
          ⟨answer::later.values,later.failure,later.checked+1,
            cellCost context value divisor capacity index+later.work⟩

def compute (context : Context) (values : List Int) (divisor : Nat) : Report :=
  let made := run context values.length divisor values 0
  { made with work := made.work+2*values.length+4 }

def budget (context : Context) (capacity inputBits divisorBits : Nat) : Nat :=
  capacity*cellBudget context capacity inputBits divisorBits+1+2*capacity+4

def CanDivide (context : Context) (value : Int) (divisor : Nat) : Prop :=
  ∃ answer,SEASeriesDivisionWork.compute context (-value) divisor=some answer

theorem complete_cell_cost (context : Context) (value : Int) (divisor capacity index inputBits divisorBits : Nat)
    (positive : 0 < divisor) (inside : index ≤ capacity)
    (bounded : value.natAbs.size ≤ inputBits) (hd : divisor.size ≤ divisorBits) :
    cellCost context value divisor capacity index ≤ cellBudget context capacity inputBits divisorBits := by
  have divided := SEASeriesDivisionWork.complete_cost context (-value) divisor inputBits divisorBits positive
    (by simpa only [Int.natAbs_neg] using bounded) hd
  have indexBits : (index : Int).natAbs.size ≤ capacity.size+1 := by
    simp only [Int.natAbs_natCast]
    have := Nat.size_le_size inside
    omega
  have indexed := charge_bound index 1 (capacity.size+1) indexBits (by simp)
  dsimp only [cellCost,cellBudget]
  omega

theorem complete_run_cost (context : Context) (values : List Int) (divisor capacity index inputBits divisorBits : Nat)
    (positive : 0 < divisor) (inside : index+values.length ≤ capacity)
    (bounded : Bounded values inputBits) (hd : divisor.size ≤ divisorBits) :
    (run context capacity divisor values index).work ≤ values.length*cellBudget context capacity inputBits divisorBits+1 := by
  induction values generalizing index with
  | nil => simp only [run,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons value rest ih =>
      have first := complete_cell_cost context value divisor capacity index inputBits divisorBits positive
        (by simp only [List.length_cons] at inside; omega) (bounded value List.mem_cons_self) hd
      have later := ih (index+1) (by simp only [List.length_cons] at inside; omega)
        (fun x member => bounded x (List.mem_cons_of_mem value member))
      cases result : SEASeriesDivisionWork.compute context (-value) divisor with
      | none =>
          simp only [run,result,List.length_cons,Nat.add_mul,Nat.one_mul]
          omega
      | some answer =>
          simp only [run,result,List.length_cons,Nat.add_mul,Nat.one_mul]
          omega

theorem complete_cost (context : Context) (values : List Int) (divisor inputBits divisorBits : Nat)
    (positive : 0 < divisor) (bounded : Bounded values inputBits) (hd : divisor.size ≤ divisorBits) :
    (compute context values divisor).work ≤ budget context values.length inputBits divisorBits := by
  have made := complete_run_cost context values divisor values.length 0 inputBits divisorBits positive
    (by omega) bounded hd
  dsimp only [compute,budget]
  omega

theorem checked_bound (context : Context) (values : List Int) (capacity divisor index : Nat) :
    (run context capacity divisor values index).checked ≤ values.length := by
  induction values generalizing index with
  | nil => simp only [run,List.length_nil,le_refl]
  | cons value rest ih =>
      cases result : SEASeriesDivisionWork.compute context (-value) divisor with
      | none => simp only [run,result,List.length_cons]; omega
      | some answer =>
          have later := ih (index+1)
          simp only [run,result,List.length_cons]
          omega

theorem checked_decomposition (context : Context) (values : List Int) (capacity divisor index : Nat) :
    (run context capacity divisor values index).checked=
      (run context capacity divisor values index).values.length+
        (if (run context capacity divisor values index).failure=none then 0 else 1) := by
  induction values generalizing index with
  | nil => rfl
  | cons value rest ih =>
      cases result : SEASeriesDivisionWork.compute context (-value) divisor with
      | none => simp only [run,result,List.length_nil,reduceCtorEq,↓reduceIte,Nat.zero_add]
      | some answer =>
          have later := ih (index+1)
          simp only [run,result,List.length_cons]
          omega

theorem accepted_iff (context : Context) (values : List Int) (capacity divisor index : Nat) :
    (run context capacity divisor values index).failure=none ↔ ∀ value∈values,CanDivide context value divisor := by
  induction values generalizing index with
  | nil => simp only [run,List.not_mem_nil,IsEmpty.forall_iff,implies_true]
  | cons value rest ih =>
      cases result : SEASeriesDivisionWork.compute context (-value) divisor with
      | none =>
          constructor
          · intro accepted
            rw [run,result] at accepted
            change some index=none at accepted
            cases accepted
          · intro all
            obtain ⟨answer,equal⟩ := all value List.mem_cons_self
            rw [result] at equal
            cases equal
      | some answer =>
          rw [run,result]
          change (run context capacity divisor rest (index+1)).failure=none ↔ _
          constructor
          · intro accepted x member
            rcases List.mem_cons.mp member with equal | later
            · subst x; exact ⟨answer,result⟩
            · exact (ih (index+1)).mp accepted x later
          · intro all
            exact (ih (index+1)).mpr (fun x member => all x (List.mem_cons_of_mem value member))

theorem accepted_counts (context : Context) (values : List Int) (capacity divisor index : Nat)
    (accepted : (run context capacity divisor values index).failure=none) :
    (run context capacity divisor values index).checked=values.length ∧
      (run context capacity divisor values index).values.length=values.length := by
  induction values generalizing index with
  | nil => exact ⟨rfl,rfl⟩
  | cons value rest ih =>
      cases result : SEASeriesDivisionWork.compute context (-value) divisor with
      | none =>
          rw [run,result] at accepted
          change some index=none at accepted
          cases accepted
      | some answer =>
          rw [run,result] at accepted
          change (run context capacity divisor rest (index+1)).failure=none at accepted
          obtain ⟨checks,length⟩ := ih (index+1) accepted
          simp only [run,result,List.length_cons,checks,length,and_self]

theorem output_bounds (context : Context) (values : List Int) (capacity divisor index inputBits : Nat)
    (bounded : Bounded values inputBits) :
    Bounded (run context capacity divisor values index).values (outputBits context inputBits) := by
  induction values generalizing index with
  | nil => intro x member; cases member
  | cons value rest ih =>
      cases result : SEASeriesDivisionWork.compute context (-value) divisor with
      | none => intro x member; simp only [run,result] at member; cases member
      | some answer =>
          have first := SEASeriesDivisionWork.output_bits context (-value) divisor inputBits answer
            (by simpa only [Int.natAbs_neg] using bounded value List.mem_cons_self) result
          have later := ih (index+1) (fun x member => bounded x (List.mem_cons_of_mem value member))
          intro x member
          rw [run,result] at member
          change x∈answer::(run context capacity divisor rest (index+1)).values at member
          rcases List.mem_cons.mp member with equal | tail
          · subst x; exact first
          · exact later x tail

theorem specified_answers (context : Context) (values : List Int) (capacity divisor index : Nat) (answer : Int→Int)
    (correct : ∀ value∈values,SEASeriesDivisionWork.compute context (-value) divisor=some (answer value)) :
    (run context capacity divisor values index).failure=none ∧
      (run context capacity divisor values index).values=values.map answer := by
  induction values generalizing index with
  | nil => exact ⟨rfl,rfl⟩
  | cons value rest ih =>
      have first := correct value List.mem_cons_self
      obtain ⟨accepted,equal⟩ := ih (index+1) (fun x member => correct x (List.mem_cons_of_mem value member))
      simp only [run,first,List.map_cons,accepted,equal,and_self]

theorem first_failure (context : Context) (values : List Int) (capacity divisor index position : Nat)
    (failed : (run context capacity divisor values index).failure=some position) :
    ∃ before bad after,values=before++bad::after ∧ position=index+before.length ∧
      (run context capacity divisor values index).checked=before.length+1 ∧
      (run context capacity divisor values index).values.length=before.length ∧
      (∀ value∈before,CanDivide context value divisor) ∧
      SEASeriesDivisionWork.compute context (-bad) divisor=none := by
  induction values generalizing index with
  | nil => cases failed
  | cons value rest ih =>
      cases result : SEASeriesDivisionWork.compute context (-value) divisor with
      | none =>
          rw [run,result] at failed
          change some index=some position at failed
          have equal : index=position := Option.some.inj failed
          refine ⟨[],value,rest,rfl,?_,?_,?_,?_,result⟩
          · simpa only [List.length_nil,Nat.add_zero] using equal.symm
          · simp only [run,result,List.length_nil,Nat.zero_add]
          · simp only [run,result,List.length_nil]
          · intro x member; cases member
      | some answer =>
          rw [run,result] at failed
          change (run context capacity divisor rest (index+1)).failure=some position at failed
          obtain ⟨before,bad,after,equal,position_eq,checks,length,prior,rejected⟩ := ih (index+1) failed
          refine ⟨value::before,bad,after,?_,?_,?_,?_,?_,rejected⟩
          · simpa only [List.cons_append] using congrArg (List.cons value) equal
          · simp only [List.length_cons]; omega
          · simp only [run,result,List.length_cons,checks] <;> omega
          · simp only [run,result,List.length_cons,length]
          · intro x member
            rcases List.mem_cons.mp member with head | tail
            · subst x; exact ⟨answer,result⟩
            · exact prior x tail

theorem integer_acceptance (context : Context) (values : List Int) (capacity divisor index : Nat)
    (mode : context.modulus=none) (divisible : ∀ value∈values,(divisor : Int) ∣ -value) :
    (run context capacity divisor values index).failure=none := by
  apply (accepted_iff context values capacity divisor index).mpr
  intro value member
  exact ⟨(-value)/(divisor : Int),(SEASeriesDivisionWork.integer_returned context (-value) divisor _ mode).mpr
    ⟨divisible value member,rfl⟩⟩

theorem composite_acceptance (context : Context) (values : List Int) (capacity divisor index p : Nat)
    (mode : context.modulus=some p) (unit : divisor.Coprime p) :
    (run context capacity divisor values index).failure=none := by
  apply (accepted_iff context values capacity divisor index).mpr
  intro value _
  exact ⟨_,(SEASeriesDivisionWork.modular_returned context (-value) divisor p _ mode).mpr ⟨unit,rfl⟩⟩

theorem rejected_prefix_cost (context : Context) (before : List Int) (bad : Int) (after : List Int)
    (capacity divisor index : Nat) (accepted : ∀ value∈before,CanDivide context value divisor)
    (rejected : SEASeriesDivisionWork.compute context (-bad) divisor=none) :
    (run context capacity divisor (before++bad::after) index).work=
      (run context capacity divisor before index).work+cellCost context bad divisor capacity (index+before.length) := by
  induction before generalizing index with
  | nil => simp only [List.nil_append,run,rejected,List.length_nil,Nat.add_zero,Nat.add_comm]
  | cons value rest ih =>
      obtain ⟨answer,first⟩ := accepted value List.mem_cons_self
      have later := ih (index+1) (fun x member => accepted x (List.mem_cons_of_mem value member))
      have position : index+(value::rest).length=(index+1)+rest.length := by simp only [List.length_cons]; omega
      rw [position]
      simp only [List.cons_append,run,first]
      omega

theorem host_agreement (left right : Context) (values : List Int) (capacity divisor index : Nat)
    (same : left.modulus=right.modulus) :
    (run left capacity divisor values index).values=(run right capacity divisor values index).values ∧
      (run left capacity divisor values index).failure=(run right capacity divisor values index).failure ∧
      (run left capacity divisor values index).checked=(run right capacity divisor values index).checked := by
  induction values generalizing index with
  | nil => exact ⟨rfl,rfl,rfl⟩
  | cons value rest ih =>
      have equal := SEASeriesDivisionWork.host_agreement left right (-value) divisor same
      cases result : SEASeriesDivisionWork.compute left (-value) divisor with
      | none =>
          have other := equal.symm.trans result
          simp only [run,result,other,and_self]
      | some answer =>
          have other := equal.symm.trans result
          obtain ⟨values,failure,checks⟩ := ih (index+1)
          simp only [run,result,other,values,failure,checks,and_self]

end Cryptopals.SEAEtaNewtonDivision
