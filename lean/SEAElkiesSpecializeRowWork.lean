import SEAEtaHostSpecialize
import SchoofDivisionBaseExpressions
import SEASeriesReductionWork

set_option autoImplicit false
set_option Elab.async false

/-! Complete descending Horner work for one raw integer relation row.
The recursive low-first representation executes the tail first, with the
original coefficient index retained. There is no materialized reversal.
Every multiply/add is priced before the actual host modular reduction;
all accumulator bounds are derived from those reductions. -/
namespace Cryptopals.SEAElkiesSpecializeRowWork

open SchoofCrtStepWork SchoofDivisionBaseExpressions SEASeriesReductionWork

structure Report where
  value : Int
  work : Nat

def controls (index : Nat) : Nat := charge index 0+charge index 1+8

def loop (context : Context) (j : Int) : List Int → Nat → Report
  | [],_ => ⟨0,1⟩
  | coefficient::rest,index =>
      let later := loop context j rest (index+1)
      let product := later.value*j
      let raw := product+coefficient
      ⟨normalize context raw,later.work+charge later.value j+charge product coefficient+
        cost context raw+controls index⟩

def headerWork (length : Nat) : Nat := charge length 1+charge (-1) 0+charge length 0+8

def compute (context : Context) (j : Int) (row : List Int) : Report :=
  let done := loop context j row 0
  ⟨done.value,done.work+headerWork row.length⟩

def indexUnit (width : Nat) : Nat := (2*(width.size+2)+1)^2
def controlBudget (width : Nat) : Nat := 2*indexUnit width+8
def headerBudget (width : Nat) : Nat := 3*indexUnit width+8
def operandBits (p coefficientBits jBits : Nat) : Nat := p.size+coefficientBits+jBits+1

def cellBudget (context : Context) (p width coefficientBits jBits : Nat) : Nat :=
  2*(2*operandBits p coefficientBits jBits+1)^2+
    SEASeriesReductionWork.budget context (operandBits p coefficientBits jBits)+controlBudget width

def budget (context : Context) (p width coefficientBits jBits : Nat) : Nat :=
  width*cellBudget context p width coefficientBits jBits+1+headerBudget width

theorem loop_value (context : Context) (p : Nat) (mode : context.modulus=some p)
    (j : Int) (row : List Int) (index : Nat) :
    (loop context j row index).value=SEAEtaHostSpecialize.specializeRow p j row := by
  induction row generalizing index with
  | nil => rfl
  | cons coefficient rest ih =>
      change normalize context ((loop context j rest (index+1)).value*j+coefficient)=
        (coefficient+j*SEAEtaHostSpecialize.specializeRow p j rest)%(p : Int)
      rw [ih,modular_exact context _ p mode]
      congr 1
      ring

theorem loop_canonical (context : Context) (p : Nat) (mode : context.modulus=some p)
    (j : Int) (row : List Int) (index : Nat) :
    0 ≤ (loop context j row index).value ∧ (loop context j row index).value < (p : Int) := by
  cases row with
  | nil =>
      have positive := context.valid p mode
      change 0 ≤ (0 : Int) ∧ (0 : Int) < p
      constructor <;> omega
  | cons coefficient rest => exact canonical context _ p mode

theorem loop_bits (context : Context) (p : Nat) (mode : context.modulus=some p)
    (j : Int) (row : List Int) (index : Nat) :
    (loop context j row index).value.natAbs.size ≤ p.size :=
  canonical_bits _ p p.size (loop_canonical context p mode j row index) (Nat.le_refl _)

theorem controls_cost (width index : Nat) (inside : index ≤ width) : controls index ≤ controlBudget width := by
  have bounded : (index : Int).natAbs.size ≤ width.size+2 := by
    simpa only [Int.natAbs_natCast] using (Nat.size_le_size inside).trans (by omega : width.size ≤ width.size+2)
  have first := charge_bound index 0 (width.size+2) bounded (by simp)
  have second := charge_bound index 1 (width.size+2) bounded (by change 1 ≤ width.size+2; omega)
  unfold controls controlBudget indexUnit
  omega

theorem header_cost (width length : Nat) (inside : length ≤ width) : headerWork length ≤ headerBudget width := by
  have bounded : (length : Int).natAbs.size ≤ width.size+2 := by
    simpa only [Int.natAbs_natCast] using (Nat.size_le_size inside).trans (by omega : width.size ≤ width.size+2)
  have zero : (0 : Int).natAbs.size ≤ width.size+2 := by simp
  have one : (1 : Int).natAbs.size ≤ width.size+2 := by change 1 ≤ width.size+2; omega
  have negative : (-1 : Int).natAbs.size ≤ width.size+2 := by change 1 ≤ width.size+2; omega
  have a := charge_bound length 1 (width.size+2) bounded one
  have b := charge_bound (-1) 0 (width.size+2) negative zero
  have c := charge_bound length 0 (width.size+2) bounded zero
  unfold headerWork headerBudget indexUnit
  omega

theorem raw_bounds (p coefficientBits jBits : Nat) (value j coefficient : Int)
    (valueBound : value.natAbs.size ≤ p.size) (jBound : j.natAbs.size ≤ jBits)
    (coefficientBound : coefficient.natAbs.size ≤ coefficientBits) :
    value.natAbs.size ≤ operandBits p coefficientBits jBits ∧
      j.natAbs.size ≤ operandBits p coefficientBits jBits ∧
      (value*j).natAbs.size ≤ operandBits p coefficientBits jBits ∧
      coefficient.natAbs.size ≤ operandBits p coefficientBits jBits ∧
      (value*j+coefficient).natAbs.size ≤ operandBits p coefficientBits jBits := by
  have product := mixed_product_bits value j p.size jBits valueBound jBound
  have added := signed_sum_bits (value*j) coefficient (p.size+jBits) coefficientBits product coefficientBound
  unfold operandBits
  omega

theorem loop_cost (context : Context) (p width coefficientBits jBits : Nat)
    (mode : context.modulus=some p) (j : Int) (jBound : j.natAbs.size ≤ jBits)
    (row : List Int) (bounded : Bounded row coefficientBits) (index : Nat)
    (room : index+row.length ≤ width) :
    (loop context j row index).work ≤ row.length*cellBudget context p width coefficientBits jBits+1 := by
  induction row generalizing index with
  | nil => simp only [loop,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons coefficient rest ih =>
      have nextRoom : index+1+rest.length ≤ width := by simp only [List.length_cons] at room; omega
      have later := ih (fun value member => bounded value (List.mem_cons_of_mem coefficient member)) (index+1) nextRoom
      have sizes := raw_bounds p coefficientBits jBits (loop context j rest (index+1)).value j coefficient
        (loop_bits context p mode j rest (index+1)) jBound (bounded coefficient List.mem_cons_self)
      have productCost := charge_bound (loop context j rest (index+1)).value j
        (operandBits p coefficientBits jBits) sizes.1 sizes.2.1
      have additionCost := charge_bound ((loop context j rest (index+1)).value*j) coefficient
        (operandBits p coefficientBits jBits) sizes.2.2.1 sizes.2.2.2.1
      have reductionCost := SEASeriesReductionWork.complete_cost context
        ((loop context j rest (index+1)).value*j+coefficient) (operandBits p coefficientBits jBits) sizes.2.2.2.2
      have controlCost := controls_cost width index (by simp only [List.length_cons] at room; omega)
      change (loop context j rest (index+1)).work+charge (loop context j rest (index+1)).value j+
        charge ((loop context j rest (index+1)).value*j) coefficient+
        cost context ((loop context j rest (index+1)).value*j+coefficient)+controls index ≤ _
      rw [List.length_cons,Nat.add_mul,Nat.one_mul]
      unfold cellBudget at later ⊢
      omega

theorem complete_cost (context : Context) (p width coefficientBits jBits : Nat)
    (mode : context.modulus=some p) (j : Int) (jBound : j.natAbs.size ≤ jBits)
    (row : List Int) (bounded : Bounded row coefficientBits) (shape : row.length ≤ width) :
    (compute context j row).work ≤ budget context p width coefficientBits jBits := by
  have loopCost := loop_cost context p width coefficientBits jBits mode j jBound row bounded 0 (by omega)
  have headerCost := header_cost width row.length shape
  have larger := Nat.mul_le_mul_right (cellBudget context p width coefficientBits jBits) shape
  unfold compute budget
  dsimp only
  omega

theorem value_exact (context : Context) (p : Nat) (mode : context.modulus=some p) (j : Int) (row : List Int) :
    (compute context j row).value=SEAEtaHostSpecialize.specializeRow p j row := loop_value context p mode j row 0

theorem output_canonical (context : Context) (p : Nat) (mode : context.modulus=some p) (j : Int) (row : List Int) :
    0 ≤ (compute context j row).value ∧ (compute context j row).value < (p : Int) := loop_canonical context p mode j row 0

theorem field_value (context : Context) (p : Nat) (mode : context.modulus=some p) (j : Int) (row : List Int) :
    ((compute context j row).value : ZMod p)=Polynomial.eval (j : ZMod p)
      (SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p row)) := by
  rw [value_exact context p mode]
  exact SEAEtaHostSpecialize.specialize_row_correct p j row

theorem host_agreement (left right : Context) (p : Nat) (leftMode : left.modulus=some p)
    (rightMode : right.modulus=some p) (j : Int) (row : List Int) :
    (compute left j row).value=(compute right j row).value := by
  rw [value_exact left p leftMode,value_exact right p rightMode]

end Cryptopals.SEAElkiesSpecializeRowWork
