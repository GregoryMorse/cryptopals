import SEAEtaExtractionRowWork

set_option autoImplicit false

/-! The actual outer extraction control: completed earlier rows remain
paid when a later residual rejects, and no subsequent row is processed.
Append fees allow copying all existing row references, so no amortized
constant-time container hypothesis is required. -/
namespace Cryptopals.SEAEtaExtractionRows

open SEASeriesReductionWork SchoofCrtStepWork

structure Input where
  values : List Int
  weight : Nat

abbrev rowReport (context : Context) (basis : Nat→Nat→Int) (precision : Nat) (input : Input) :=
  SEAEtaExtractionRowWork.compute context input.values basis precision input.weight

def guardCost (index total : Nat) : Nat := charge index total+index.size+5
def advanceCost (index : Nat) : Nat := charge index 1+(index+1)+3

structure Report where
  rows : Option (List (List Int))
  failure : Option (Nat×Nat)
  processed : Nat
  checked : Nat
  updates : Nat
  work : Nat

def run (context : Context) (basis : Nat→Nat→Int) (precision total : Nat) : List Input→Nat→Report
  | [],index => ⟨some [],none,0,0,0,guardCost index total+1⟩
  | input::rest,index =>
      let made := rowReport context basis precision input
      match made.failure with
      | some cell => ⟨none,some (index,cell),1,made.checked,made.updates,guardCost index total+made.work+1⟩
      | none =>
          let later := run context basis precision total rest (index+1)
          ⟨later.rows.map (fun rows => made.candidate::rows),later.failure,later.processed+1,
            made.checked+later.checked,made.updates+later.updates,
            guardCost index total+made.work+advanceCost index+later.work⟩

def compute (context : Context) (basis : Nat→Nat→Int) (precision : Nat) (inputs : List Input) : Report :=
  let made := run context basis precision inputs.length inputs 0
  { made with work := made.work+3 }

def budget (context : Context) (precision total inputBits basisBits : Nat) : List Input→Nat→Nat
  | [],index => guardCost index total+1
  | input::rest,index =>
      guardCost index total+SEAEtaExtractionRowWork.budget context precision input.weight inputBits basisBits+
        advanceCost index+1+budget context precision total inputBits basisBits rest (index+1)

def entryBudget (context : Context) (precision inputBits basisBits : Nat) (inputs : List Input) : Nat :=
  budget context precision inputs.length inputBits basisBits inputs 0+3

def InputsBounded (inputs : List Input) (precision maxWeight inputBits : Nat) : Prop :=
  ∀ input∈inputs,input.values.length=precision ∧ input.weight ≤ maxWeight ∧ Bounded input.values inputBits

theorem source_counter_domain (inputs : List Input) (index total : Nat) (domain : total=index+inputs.length) :
    index ≤ total ∧ (inputs=[] ↔ index=total) := by
  constructor
  · omega
  · constructor
    · intro empty
      simp only [empty,List.length_nil,Nat.add_zero] at domain
      exact domain.symm
    · intro stopped
      have length : inputs.length=0 := by omega
      cases inputs with
      | nil => rfl
      | cons input rest => simp only [List.length_cons] at length; omega

theorem complete_run_cost (context : Context) (basis : Nat→Nat→Int)
    (precision total maxWeight inputBits basisBits : Nat) (inputs : List Input) (index : Nat)
    (enough : maxWeight < precision) (hi : InputsBounded inputs precision maxWeight inputBits)
    (hb : ∀ degree ≤ maxWeight,∀ n < precision,(basis degree n).natAbs.size ≤ basisBits) :
    (run context basis precision total inputs index).work ≤ budget context precision total inputBits basisBits inputs index := by
  induction inputs generalizing index with
  | nil => rfl
  | cons input rest ih =>
      have first := hi input List.mem_cons_self
      have made := SEAEtaExtractionRowWork.complete_cost context input.values basis precision input.weight inputBits basisBits
        first.1 (first.2.1.trans_lt enough) first.2.2 (fun d within n inside => hb d (within.trans first.2.1) n inside)
      change (rowReport context basis precision input).work ≤
        SEAEtaExtractionRowWork.budget context precision input.weight inputBits basisBits at made
      have later := ih (index+1) (fun x member => hi x (List.mem_cons_of_mem input member))
      cases failed : (rowReport context basis precision input).failure <;>
        simp only [run,failed,budget] <;> omega

theorem complete_entry_cost (context : Context) (basis : Nat→Nat→Int)
    (precision maxWeight inputBits basisBits : Nat) (inputs : List Input)
    (enough : maxWeight < precision) (hi : InputsBounded inputs precision maxWeight inputBits)
    (hb : ∀ degree ≤ maxWeight,∀ n < precision,(basis degree n).natAbs.size ≤ basisBits) :
    (compute context basis precision inputs).work ≤ entryBudget context precision inputBits basisBits inputs := by
  exact Nat.add_le_add_right (complete_run_cost context basis precision inputs.length maxWeight inputBits basisBits
    inputs 0 enough hi hb) 3

theorem processed_le_length (context : Context) (basis : Nat→Nat→Int) (precision total : Nat) (inputs : List Input) (index : Nat) :
    (run context basis precision total inputs index).processed ≤ inputs.length := by
  induction inputs generalizing index with
  | nil => simp only [run,List.length_nil,le_refl]
  | cons input rest ih =>
      have later := ih (index+1)
      cases failed : (rowReport context basis precision input).failure <;>
        simp only [run,failed,List.length_cons] <;> omega

theorem accepted_iff (context : Context) (basis : Nat→Nat→Int) (precision total : Nat) (inputs : List Input) (index : Nat) :
    (run context basis precision total inputs index).failure=none ↔
      ∀ input∈inputs,(rowReport context basis precision input).failure=none := by
  induction inputs generalizing index with
  | nil =>
      constructor
      · intro _ input impossible
        exact False.elim (List.not_mem_nil impossible)
      · intro _
        rfl
  | cons input rest ih =>
      cases failed : (rowReport context basis precision input).failure with
      | none =>
          simp only [run,failed]
          constructor
          · intro accepted x member
            rcases List.mem_cons.mp member with rfl|member
            · exact failed
            · exact (ih (index+1)).mp accepted x member
          · intro all
            exact (ih (index+1)).mpr (fun x member => all x (List.mem_cons_of_mem input member))
      | some cell =>
          simp only [run,failed]
          constructor
          · intro impossible; contradiction
          · intro all
            have zero := all input List.mem_cons_self
            rw [failed] at zero
            contradiction

theorem accepted_rows (context : Context) (basis : Nat→Nat→Int) (precision total : Nat) (inputs : List Input) (index : Nat)
    (all : ∀ input∈inputs,(rowReport context basis precision input).failure=none) :
    (run context basis precision total inputs index).rows=some (inputs.map (fun input => (rowReport context basis precision input).candidate)) ∧
      (run context basis precision total inputs index).processed=inputs.length ∧
      (run context basis precision total inputs index).checked=inputs.length*precision := by
  induction inputs generalizing index with
  | nil => simp only [run,List.map_nil,List.length_nil,Nat.zero_mul,and_self]
  | cons input rest ih =>
      have first := all input List.mem_cons_self
      have later := ih (index+1) (fun x member => all x (List.mem_cons_of_mem input member))
      have checked := SEAEtaExtractionRowWork.accepted_checked context input.values basis precision input.weight first
      simp only [run,first,List.map_cons,List.length_cons]
      rw [later.1]
      simp only [Option.map_some]
      exact ⟨True.intro,by omega,by nlinarith [later.2.2]⟩

def acceptedPrefixCost (context : Context) (basis : Nat→Nat→Int) (precision total : Nat) : List Input→Nat→Nat
  | [],_ => 0
  | input::rest,index => guardCost index total+(rowReport context basis precision input).work+advanceCost index+
      acceptedPrefixCost context basis precision total rest (index+1)

theorem rejected_prefix (context : Context) (basis : Nat→Nat→Int) (precision total : Nat)
    (before after : List Input) (bad : Input) (index cell : Nat)
    (accepted : ∀ input∈before,(rowReport context basis precision input).failure=none)
    (rejected : (rowReport context basis precision bad).failure=some cell) :
    (run context basis precision total (before++bad::after) index).rows=none ∧
    (run context basis precision total (before++bad::after) index).failure=some (index+before.length,cell) ∧
    (run context basis precision total (before++bad::after) index).processed=before.length+1 ∧
    (run context basis precision total (before++bad::after) index).checked=before.length*precision+cell+1 ∧
    (run context basis precision total (before++bad::after) index).work=
      acceptedPrefixCost context basis precision total before index+guardCost (index+before.length) total+
        (rowReport context basis precision bad).work+1 := by
  induction before generalizing index with
  | nil =>
      have checked := SEAEtaExtractionRowWork.rejected_checked context bad.values basis precision bad.weight cell rejected
      simp only [List.nil_append,run,rejected,acceptedPrefixCost,List.length_nil,Nat.add_zero,Nat.zero_mul,Nat.zero_add]
      exact ⟨True.intro,True.intro,True.intro,checked,True.intro⟩
  | cons input rest ih =>
      have first := accepted input List.mem_cons_self
      have later := ih (index+1) (fun x member => accepted x (List.mem_cons_of_mem input member))
      have checked := SEAEtaExtractionRowWork.accepted_checked context input.values basis precision input.weight first
      have position : index+1+rest.length=index+(rest.length+1) := by omega
      simp only [List.cons_append,run,first,acceptedPrefixCost,List.length_cons]
      rw [later.1]
      simp only [Option.map_none]
      refine ⟨True.intro,later.2.1.trans (congrArg (fun n => some (n,cell)) position),?_,?_,?_⟩
      · omega
      · nlinarith [later.2.2.2.1]
      · rw [later.2.2.2.2,position]
        omega

theorem failure_witness (context : Context) (basis : Nat→Nat→Int) (precision total : Nat)
    (inputs : List Input) (index row cell : Nat)
    (rejected : (run context basis precision total inputs index).failure=some (row,cell)) :
    ∃ before bad after,inputs=before++bad::after ∧
      (∀ input∈before,(rowReport context basis precision input).failure=none) ∧
      (rowReport context basis precision bad).failure=some cell ∧ row=index+before.length := by
  induction inputs generalizing index with
  | nil => simp only [run] at rejected; contradiction
  | cons input rest ih =>
      cases failed : (rowReport context basis precision input).failure with
      | none =>
          have next : (run context basis precision total rest (index+1)).failure=some (row,cell) := by
            simpa only [run,failed] using rejected
          obtain ⟨before,bad,after,equal,accepted,failure,position⟩ := ih (index+1) next
          refine ⟨input::before,bad,after,?_,?_,failure,?_⟩
          · simp only [List.cons_append,equal]
          · intro x member
            rcases List.mem_cons.mp member with rfl|member
            · exact failed
            · exact accepted x member
          · simp only [List.length_cons]
            omega
      | some current =>
          have pair : (index,current)=(row,cell) := Option.some.inj (by simpa only [run,failed] using rejected)
          have rowEqual : index=row := congrArg Prod.fst pair
          have cellEqual : current=cell := congrArg Prod.snd pair
          refine ⟨[],input,rest,rfl,?_,?_,?_⟩
          · simp
          · simpa only [cellEqual] using failed
          · simpa only [List.length_nil,Nat.add_zero] using rowEqual.symm

theorem first_failure_counts (context : Context) (basis : Nat→Nat→Int) (precision total : Nat)
    (inputs : List Input) (index row cell : Nat)
    (rejected : (run context basis precision total inputs index).failure=some (row,cell)) :
    index ≤ row ∧ row < index+inputs.length ∧ cell < precision ∧
    (run context basis precision total inputs index).processed=row-index+1 ∧
    (run context basis precision total inputs index).checked=(row-index)*precision+cell+1 ∧
    (run context basis precision total inputs index).rows=none := by
  obtain ⟨before,bad,after,equal,accepted,failure,position⟩ := failure_witness context basis precision total inputs index row cell rejected
  have priced := rejected_prefix context basis precision total before after bad index cell accepted failure
  have inner := SEAEtaExtractionRowWork.rejected_inside context bad.values basis precision bad.weight cell failure
  have offset : row-index=before.length := by omega
  rw [offset,equal,List.length_append,List.length_cons]
  exact ⟨by omega,by omega,inner,priced.2.2.1,priced.2.2.2.1,priced.1⟩

theorem returned_iff (context : Context) (basis : Nat→Nat→Int) (precision total : Nat) (inputs : List Input) (index : Nat) :
    (run context basis precision total inputs index).failure=none ↔
      (run context basis precision total inputs index).rows=some (inputs.map (fun input => (rowReport context basis precision input).candidate)) := by
  constructor
  · intro accepted
    exact (accepted_rows context basis precision total inputs index
      ((accepted_iff context basis precision total inputs index).mp accepted)).1
  · intro returned
    cases failed : (run context basis precision total inputs index).failure with
    | none => rfl
    | some pair =>
        obtain ⟨row,cell⟩ := pair
        have noRows := (first_failure_counts context basis precision total inputs index row cell failed).2.2.2.2.2
        rw [noRows] at returned
        contradiction

end Cryptopals.SEAEtaExtractionRows
