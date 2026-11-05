import SEAElkiesSpecializeRowWork
import SEAEtaNormalizeWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete forward collection of specialized rows, with independent
descending Horner executions, growing output-buffer work and final copy.
Every bound uses incoming row count/width/height, never returned heights. -/
namespace Cryptopals.SEAElkiesSpecializeRowsWork

open SchoofCrtStepWork SEASeriesReductionWork

structure Report where
  values : List Int
  work : Nat

def collect (context : Context) (j : Int) : List (List Int) → Nat → Report
  | [],_ => ⟨[],1⟩
  | row::rest,stored =>
      let first := SEAElkiesSpecializeRowWork.compute context j row
      let later := collect context j rest (stored+1)
      ⟨first.value::later.values,first.work+SEAEtaNormalizeWork.appendWork stored+later.work+3⟩

def collectBudget (context : Context) (p count width coefficientBits jBits : Nat) : Nat :=
  count*(SEAElkiesSpecializeRowWork.budget context p width coefficientBits jBits+
    SEAEtaNormalizeWork.appendBudget count+3)+1

def finishWork (p count : Nat) : Nat := count*(p.size+1)+SEAEtaNormalizeWork.appendWork count+4
def finishBudget (p count : Nat) : Nat := count*(p.size+1)+SEAEtaNormalizeWork.appendBudget (count+1)+4

def compute (context : Context) (p : Nat) (j : Int) (rows : List (List Int)) : Report :=
  let done := collect context j rows 0
  ⟨done.values,done.work+finishWork p rows.length⟩

def budget (context : Context) (p count width coefficientBits jBits : Nat) : Nat :=
  collectBudget context p count width coefficientBits jBits+finishBudget p count

theorem collect_values (context : Context) (p : Nat) (mode : context.modulus=some p)
    (j : Int) (rows : List (List Int)) (stored : Nat) :
    (collect context j rows stored).values=SEAEtaHostSpecialize.specializeRows p j rows := by
  induction rows generalizing stored with
  | nil => rfl
  | cons row rest ih =>
      change (SEAElkiesSpecializeRowWork.compute context j row).value::(collect context j rest (stored+1)).values=
        SEAEtaHostSpecialize.specializeRow p j row::SEAEtaHostSpecialize.specializeRows p j rest
      rw [SEAElkiesSpecializeRowWork.value_exact context p mode,ih]

theorem collect_length (context : Context) (j : Int) (rows : List (List Int)) (stored : Nat) :
    (collect context j rows stored).values.length=rows.length := by
  induction rows generalizing stored with
  | nil => rfl
  | cons row rest ih =>
      change (collect context j rest (stored+1)).values.length+1=rest.length+1
      rw [ih]

theorem collect_cost (context : Context) (p count width coefficientBits jBits : Nat)
    (mode : context.modulus=some p) (j : Int) (jBound : j.natAbs.size ≤ jBits)
    (rows : List (List Int)) (bounded : SEAEtaNormalizeWork.InputsBounded rows width coefficientBits)
    (stored : Nat) (room : stored+rows.length ≤ count) :
    (collect context j rows stored).work ≤ rows.length*(SEAElkiesSpecializeRowWork.budget context p width coefficientBits jBits+
      SEAEtaNormalizeWork.appendBudget count+3)+1 := by
  induction rows generalizing stored with
  | nil => simp only [collect,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons row rest ih =>
      have incoming := bounded row List.mem_cons_self
      have first := SEAElkiesSpecializeRowWork.complete_cost context p width coefficientBits jBits mode j jBound row incoming.2 incoming.1
      have appended := SEAEtaNormalizeWork.append_cost stored count (by simp only [List.length_cons] at room; omega)
      have later := ih (fun r member => bounded r (List.mem_cons_of_mem row member)) (stored+1)
        (by simp only [List.length_cons] at room; omega)
      change (SEAElkiesSpecializeRowWork.compute context j row).work+SEAEtaNormalizeWork.appendWork stored+
        (collect context j rest (stored+1)).work+3 ≤ _
      rw [List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem finish_cost (p count cap : Nat) (inside : count ≤ cap) : finishWork p count ≤ finishBudget p cap := by
  have cells := Nat.mul_le_mul_right (p.size+1) inside
  have controls := SEAEtaNormalizeWork.append_cost count (cap+1) (by omega)
  unfold finishWork finishBudget
  omega

theorem complete_cost (context : Context) (p count width coefficientBits jBits : Nat)
    (mode : context.modulus=some p) (j : Int) (jBound : j.natAbs.size ≤ jBits)
    (rows : List (List Int)) (bounded : SEAEtaNormalizeWork.InputsBounded rows width coefficientBits)
    (shape : rows.length ≤ count) :
    (compute context p j rows).work ≤ budget context p count width coefficientBits jBits := by
  have collected := collect_cost context p count width coefficientBits jBits mode j jBound rows bounded 0 (by omega)
  have larger := Nat.mul_le_mul_right (SEAElkiesSpecializeRowWork.budget context p width coefficientBits jBits+
    SEAEtaNormalizeWork.appendBudget count+3) shape
  have finished := finish_cost p rows.length count shape
  unfold compute budget collectBudget
  dsimp only
  omega

theorem values_exact (context : Context) (p : Nat) (mode : context.modulus=some p)
    (j : Int) (rows : List (List Int)) :
    (compute context p j rows).values=SEAEtaHostSpecialize.specializeRows p j rows := collect_values context p mode j rows 0

theorem output_length (context : Context) (p : Nat) (j : Int) (rows : List (List Int)) :
    (compute context p j rows).values.length=rows.length := collect_length context j rows 0

theorem collect_canonical (context : Context) (p : Nat) (mode : context.modulus=some p)
    (j : Int) (rows : List (List Int)) (stored : Nat) :
    ∀ value∈(collect context j rows stored).values,0 ≤ value ∧ value < (p : Int) := by
  induction rows generalizing stored with
  | nil => intro value member; cases member
  | cons row rest ih =>
      intro value member
      rcases List.mem_cons.mp member with same | later
      · subst value
        exact SEAElkiesSpecializeRowWork.output_canonical context p mode j row
      · exact ih (stored+1) value later

theorem output_canonical (context : Context) (p : Nat) (mode : context.modulus=some p)
    (j : Int) (rows : List (List Int)) :
    ∀ value∈(compute context p j rows).values,0 ≤ value ∧ value < (p : Int) := collect_canonical context p mode j rows 0

theorem output_bits (context : Context) (p : Nat) (mode : context.modulus=some p)
    (j : Int) (rows : List (List Int)) : Bounded (compute context p j rows).values p.size := by
  intro value member
  exact canonical_bits value p p.size (output_canonical context p mode j rows value member) (Nat.le_refl _)

end Cryptopals.SEAElkiesSpecializeRowsWork
