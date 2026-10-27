import SEASeriesInverseLoop

set_option autoImplicit false

/-! Complete guarded unit-inverse entry, for positive retained precision.
Invalid constants reject before buffer initialization or any product.
Accepted integer/modular values are the actual two-sided formal inverse
prefix. Complete loop work uses derived states and original input height. -/
namespace Cryptopals.SEASeriesInverseWork

open SEASeriesReductionWork SEASeriesStreams

def guardCost (input : List Int) : Nat :=
  3+(if input=[] then 0 else SchoofCrtStepWork.charge (input.getD 0 0) 1+3)
def guardBudget (inputBits : Nat) : Nat := (inputBits+2)^2+6

structure Report where
  values : Option (List Int)
  work : Nat
  steps : Nat
  products : Nat

def compute (context : Context) (input : List Int) (precision : Nat) : Report :=
  if input=[] ∨ input.getD 0 0≠1 then ⟨none,guardCost input+1,0,0⟩ else
    let made := SEASeriesInverseLoop.run context input (precision-1) [1]
    ⟨some made.values,guardCost input+precision+7+made.work,made.steps,made.products⟩

def budget (context : Context) (inputBits precision : Nat) : Nat :=
  guardBudget inputBits+precision+7+SEASeriesInverseLoop.budget context inputBits precision (precision-1)

theorem guard_cost (input : List Int) (inputBits : Nat) (bounded : Bounded input inputBits) :
    guardCost input≤guardBudget inputBits := by
  have coefficient := getD_bits input inputBits 0 bounded
  simp only [List.getD_eq_getElem?_getD] at coefficient
  simp only [guardCost,guardBudget,SchoofCrtStepWork.charge]
  split
  · omega
  · norm_num
    nlinarith

theorem rejected (context : Context) (input : List Int) (precision : Nat)
    (invalid : input=[] ∨ input.getD 0 0≠1) :
    compute context input precision=⟨none,guardCost input+1,0,0⟩ := by simp only [compute,invalid,↓reduceIte]

theorem accepted_values (context : Context) (input : List Int) (precision : Nat)
    (valid : input≠[] ∧ input.getD 0 0=1) :
    (compute context input precision).values=some (SEASeriesInverseLoop.run context input (precision-1) [1]).values := by
  have invalid : ¬(input=[] ∨ input.getD 0 0≠1) := fun bad => bad.elim valid.1 (fun wrong => wrong valid.2)
  simp only [compute,invalid,↓reduceIte]

theorem returned_valid (context : Context) (input values : List Int) (precision : Nat)
    (returned : (compute context input precision).values=some values) : input≠[] ∧ input.getD 0 0=1 := by
  unfold compute at returned
  split at returned
  · contradiction
  · rename_i valid
    simpa only [not_or,not_not] using valid

theorem returned_values (context : Context) (input values : List Int) (precision : Nat)
    (returned : (compute context input precision).values=some values) :
    values=(SEASeriesInverseLoop.run context input (precision-1) [1]).values :=
  Option.some.inj (returned.symm.trans (accepted_values context input precision (returned_valid context input values precision returned)))

theorem complete_cost (context : Context) (input : List Int) (precision inputBits : Nat)
    (positive : 0<precision) (bounded : Bounded input inputBits) :
    (compute context input precision).work≤budget context inputBits precision := by
  have guard := guard_cost input inputBits bounded
  have loop := SEASeriesInverseLoop.complete_cost context input [1] inputBits precision (precision-1)
    (SEASeriesInverseState.initial_valid context input) bounded (by simp only [List.length_singleton]; omega)
  unfold compute
  split
  · dsimp only
    unfold budget SEASeriesInverseLoop.budget
    omega
  · dsimp only
    unfold budget
    omega

theorem output_length (context : Context) (input values : List Int) (precision : Nat)
    (positive : 0<precision) (returned : (compute context input precision).values=some values) : values.length=precision := by
  rw [returned_values context input values precision returned,SEASeriesInverseLoop.length_exact,List.length_singleton]
  omega

theorem output_bounds (context : Context) (input values : List Int) (precision inputBits : Nat)
    (positive : 0<precision) (bounded : Bounded input inputBits)
    (returned : (compute context input precision).values=some values) :
    Bounded values (SEASeriesInverseState.filledBits context precision inputBits) := by
  rw [returned_values context input values precision returned]
  exact SEASeriesInverseLoop.output_bounds context input [1] inputBits precision (precision-1)
    (SEASeriesInverseState.initial_valid context input) bounded (by simp only [List.length_singleton]; omega)

theorem steps_exact (context : Context) (input : List Int) (precision : Nat)
    (valid : input≠[] ∧ input.getD 0 0=1) : (compute context input precision).steps=precision-1 := by
  have invalid : ¬(input=[] ∨ input.getD 0 0≠1) := fun bad => bad.elim valid.1 (fun wrong => wrong valid.2)
  simp only [compute,invalid,↓reduceIte,SEASeriesInverseLoop.steps_exact]

theorem products_exact (context : Context) (input : List Int) (precision : Nat)
    (valid : input≠[] ∧ input.getD 0 0=1) :
    (compute context input precision).products=SEASeriesInverseLoop.productSchedule input.length 1 (precision-1) := by
  have invalid : ¬(input=[] ∨ input.getD 0 0≠1) := fun bad => bad.elim valid.1 (fun wrong => wrong valid.2)
  simp only [compute,invalid,↓reduceIte,SEASeriesInverseLoop.products_exact,List.length_singleton]

variable {R : Type*} [CommRing R]

theorem coefficient_exact (f : Int→+*R) (context : Context)
    (preserves : ∀ value, f (normalize context value)=f value) (input values : List Int) (precision n : Nat)
    (positive : 0<precision) (inside : n<precision) (returned : (compute context input precision).values=some values) :
    stream f values n=SEAEtaPhase.inverseUnitCoefficient (stream f input) n := by
  rw [returned_values context input values precision returned]
  exact SEASeriesInverseLoop.coefficient_exact f context preserves input (precision-1) n (by omega)

theorem integer_coefficient (context : Context) (mode : context.modulus=none) (input values : List Int) (precision n : Nat)
    (positive : 0<precision) (inside : n<precision) (returned : (compute context input precision).values=some values) :
    values.getD n 0=SEAEtaPhase.inverseUnitCoefficient (fun i => input.getD i 0) n :=
  coefficient_exact (RingHom.id Int) context (integer_normalization context mode) input values precision n positive inside returned

theorem modular_coefficient (context : Context) (p : Nat) (mode : context.modulus=some p)
    (input values : List Int) (precision n : Nat) (positive : 0<precision) (inside : n<precision)
    (returned : (compute context input precision).values=some values) :
    (values.getD n 0 : ZMod p)=SEAEtaPhase.inverseUnitCoefficient (fun i => (input.getD i 0 : ZMod p)) n :=
  coefficient_exact (Int.castRingHom (ZMod p)) context (modular_normalization context p mode) input values precision n positive inside returned

theorem inverse_left (f : Int→+*R) (context : Context)
    (preserves : ∀ value, f (normalize context value)=f value) (input values : List Int) (precision n : Nat)
    (positive : 0<precision) (inside : n<precision) (returned : (compute context input precision).values=some values) :
    SEAEtaPhase.convolutionCoefficient (stream f values) (stream f input) n=if n=0 then 1 else 0 := by
  have valid := returned_valid context input values precision returned
  have constant : stream f input 0=1 := by simp only [stream,valid.2,map_one]
  calc
    SEAEtaPhase.convolutionCoefficient (stream f values) (stream f input) n=
        SEAEtaPhase.convolutionCoefficient (SEAEtaPhase.inverseUnitCoefficient (stream f input)) (stream f input) n := by
      unfold SEAEtaPhase.convolutionCoefficient
      apply Finset.sum_congr rfl
      intro i member
      have index : i≤n := by have := Finset.mem_range.mp member; omega
      rw [coefficient_exact f context preserves input values precision i positive (by omega) returned]
    _ = if n=0 then 1 else 0 := SEAEtaPhase.inverse_unit_convolution (stream f input) constant n

theorem inverse_right (f : Int→+*R) (context : Context)
    (preserves : ∀ value, f (normalize context value)=f value) (input values : List Int) (precision n : Nat)
    (positive : 0<precision) (inside : n<precision) (returned : (compute context input precision).values=some values) :
    SEAEtaPhase.convolutionCoefficient (stream f input) (stream f values) n=if n=0 then 1 else 0 := by
  rw [SEAEtaPhase.convolution_coefficient_comm]
  exact inverse_left f context preserves input values precision n positive inside returned

end Cryptopals.SEASeriesInverseWork
