import SEAEtaE4Values
import SEASeriesPowerWork

set_option autoImplicit false

/-! Complete integer E4-constructor work. Python's cube and C#'s three
left-associated products retain their actual operand widths. Reached cell
values and every row-prefix envelope are derived before pricing updates. -/
namespace Cryptopals.SEAEtaE4Work

open SEAEtaE4Schedule SEAEtaE4Values SEASeriesReductionWork SchoofCrtStepWork

def scalarBits (precision : Nat) : Nat := (240 : Nat).size+3*precision.size
def indexBits (precision : Nat) : Nat := (2*precision+1).size
def bits (precision : Nat) : Nat := (cap precision).size+scalarBits precision+indexBits precision
def unit (precision : Nat) : Nat := (2*bits precision+1)^2

def scalarCost (csharp : Bool) (divisor : Nat) (incoming : Int) : Nat :=
  let d : Int := divisor
  (if csharp then charge 240 d+charge (240*d) d+charge (240*d*d) d else
    charge d d+charge (d*d) d+charge 240 (d*d*d))+charge incoming (delta divisor)

def bodyCost (csharp : Bool) (precision divisor index : Nat) : Nat :=
  let n := point divisor index
  scalarCost csharp divisor (cell precision n divisor)+charge n precision+charge n divisor+n.size+9

def rowExtras (csharp : Bool) (precision divisor : Nat) : Nat :=
  if divisor=0 then 0 else
    charge divisor precision+charge (exit precision divisor) precision+charge divisor 1+divisor.size+8+
      if csharp then 0 else charge ((precision-1 : Nat) : Int) divisor+3

def rowCost (csharp : Bool) (precision divisor : Nat) : Nat :=
  (∑ i : Fin (rowCount precision divisor),bodyCost csharp precision divisor i)+rowExtras csharp precision divisor

def bodyBudget (precision : Nat) : Nat := 6*unit precision+bits precision+9
def rowBudget (precision : Nat) : Nat := 4*unit precision+bits precision+11

def work (csharp : Bool) (precision : Nat) : Nat :=
  precision+5+(∑ d : Fin precision,rowCost csharp precision d)+charge precision precision+1

def budget (precision : Nat) : Nat :=
  precision+5+precision*precision*bodyBudget precision+precision*rowBudget precision+unit precision+1

structure Report where
  values : List Int
  work : Nat
  updates : Nat

def compute (csharp : Bool) (precision : Nat) : Report :=
  ⟨List.ofFn (fun n : Fin precision => cell precision n precision),work csharp precision,updates precision⟩

theorem scalar_temporaries (precision divisor : Nat) (within : divisor ≤ precision) :
    (divisor : Int).natAbs.size ≤ scalarBits precision ∧
    (240*(divisor : Int)).natAbs.size ≤ scalarBits precision ∧
    (240*(divisor : Int)*divisor).natAbs.size ≤ scalarBits precision ∧
    ((divisor : Int)*divisor).natAbs.size ≤ scalarBits precision ∧
    ((divisor : Int)*divisor*divisor).natAbs.size ≤ scalarBits precision ∧
    (delta divisor).natAbs.size ≤ scalarBits precision := by
  have d : (divisor : Int).natAbs.size ≤ precision.size := by
    simpa only [Int.natAbs_natCast] using Nat.size_le_size within
  have c : (240 : Int).natAbs.size ≤ (240 : Nat).size := le_refl _
  have c1 := signed_product_bits 240 divisor (240 : Nat).size precision.size c d
  have c2 := signed_product_bits (240*(divisor : Int)) divisor ((240 : Nat).size+precision.size) precision.size c1 d
  have c3 := signed_product_bits (240*(divisor : Int)*divisor) divisor
    ((240 : Nat).size+precision.size+precision.size) precision.size c2 d
  have p2 := signed_product_bits divisor divisor precision.size precision.size d d
  have p3 := signed_product_bits ((divisor : Int)*divisor) divisor (precision.size+precision.size) precision.size p2 d
  have same : delta divisor=240*(divisor : Int)*divisor*divisor := by simp only [delta,Nat.cast_mul,Nat.cast_ofNat]
  rw [← same] at c3
  unfold scalarBits
  omega

theorem scalar_cost (csharp : Bool) (precision divisor : Nat) (incoming : Int)
    (within : divisor ≤ precision) (bounded : incoming.natAbs.size ≤ (cap precision).size) :
    scalarCost csharp divisor incoming ≤ 4*unit precision := by
  obtain ⟨d,c1,c2,p2,p3,deltaBound⟩ := scalar_temporaries precision divisor within
  have combined : scalarBits precision ≤ bits precision := by unfold bits; omega
  have c : (240 : Int).natAbs.size ≤ bits precision := by change (240 : Nat).size ≤ _; unfold bits scalarBits; omega
  have old : incoming.natAbs.size ≤ bits precision := by unfold bits; omega
  have h1 := charge_bound 240 divisor (bits precision) c (d.trans combined)
  have h2 := charge_bound (240*(divisor : Int)) divisor (bits precision) (c1.trans combined) (d.trans combined)
  have h3 := charge_bound (240*(divisor : Int)*divisor) divisor (bits precision) (c2.trans combined) (d.trans combined)
  have h4 := charge_bound (divisor : Int) divisor (bits precision) (d.trans combined) (d.trans combined)
  have h5 := charge_bound ((divisor : Int)*divisor) divisor (bits precision) (p2.trans combined) (d.trans combined)
  have h6 := charge_bound 240 ((divisor : Int)*divisor*divisor) (bits precision) c (p3.trans combined)
  have added := charge_bound incoming (delta divisor) (bits precision) old (deltaBound.trans combined)
  unfold scalarCost unit
  split <;> dsimp only <;> omega

theorem index_size (precision n : Nat) (within : n ≤ 2*precision+1) : n.size ≤ bits precision := by
  have bound := Nat.size_le_size within
  unfold bits indexBits
  omega

theorem nat_charge (precision left right : Nat) (hl : left ≤ 2*precision+1) (hr : right ≤ 2*precision+1) :
    charge left right ≤ unit precision :=
  charge_bound left right (bits precision)
    (by simpa only [Int.natAbs_natCast] using index_size precision left hl)
    (by simpa only [Int.natAbs_natCast] using index_size precision right hr)

theorem body_cost (csharp : Bool) (precision divisor index : Nat) (positive : 0 < precision)
    (entered : divisor < precision) (inside : index < rowCount precision divisor) :
    bodyCost csharp precision divisor index ≤ bodyBudget precision := by
  have address := row_point_inside precision divisor index positive inside
  have raw := scalar_cost csharp precision divisor (cell precision (point divisor index) divisor)
    entered.le (cell_bits precision _ divisor entered.le)
  have guard := nat_charge precision (point divisor index) precision (by omega) (by omega)
  have advance := nat_charge precision (point divisor index) divisor (by omega) (by omega)
  have width := index_size precision (point divisor index) (by omega)
  unfold bodyCost bodyBudget
  dsimp only
  omega

theorem row_extras_cost (csharp : Bool) (precision divisor : Nat) (positive : 0 < precision)
    (entered : divisor < precision) : rowExtras csharp precision divisor ≤ rowBudget precision := by
  by_cases zero : divisor=0
  · simp only [rowExtras,zero,ite_true]; unfold rowBudget; omega
  · have hd : 0 < divisor := Nat.pos_of_ne_zero zero
    have last := (row_exit precision divisor positive hd).2
    have first := nat_charge precision divisor precision (by omega) (by omega)
    have terminal := nat_charge precision (exit precision divisor) precision (by omega) (by omega)
    have advance := nat_charge precision divisor 1 (by omega) (by omega)
    simp only [Nat.cast_one] at advance
    have range := nat_charge precision (precision-1) divisor (by omega) (by omega)
    have width := index_size precision divisor (by omega)
    simp only [rowExtras,zero,ite_false,rowBudget]
    split <;> omega

theorem row_cost (csharp : Bool) (precision divisor : Nat) (positive : 0 < precision)
    (entered : divisor < precision) :
    rowCost csharp precision divisor ≤ precision*bodyBudget precision+rowBudget precision := by
  have summed := Finset.sum_le_sum (s := (Finset.univ : Finset (Fin (rowCount precision divisor))))
    (f := fun index : Fin (rowCount precision divisor) => bodyCost csharp precision divisor index)
    (g := fun _ : Fin (rowCount precision divisor) => bodyBudget precision)
    (by intro index _; exact body_cost csharp precision divisor index positive entered index.isLt)
  simp only [Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul,Nat.cast_id] at summed
  have count := Nat.mul_le_mul_right (bodyBudget precision) (row_count_bound precision divisor)
  have extras := row_extras_cost csharp precision divisor positive entered
  unfold rowCost
  omega

theorem complete_cost (csharp : Bool) (precision : Nat) (positive : 0 < precision) :
    (compute csharp precision).work ≤ budget precision := by
  have summed := Finset.sum_le_sum (s := (Finset.univ : Finset (Fin precision)))
    (f := fun d : Fin precision => rowCost csharp precision d) (g := fun _ => precision*bodyBudget precision+rowBudget precision)
    (by intro d _; exact row_cost csharp precision d positive d.isLt)
  simp only [Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul,Nat.cast_id] at summed
  have last := nat_charge precision precision precision (by omega) (by omega)
  simp only [compute,work,budget]
  nlinarith

theorem output_length (csharp : Bool) (precision : Nat) : (compute csharp precision).values.length=precision := List.length_ofFn

theorem coefficient (csharp : Bool) (precision n : Nat) (inside : n < precision) :
    (compute csharp precision).values.getD n 0=cell precision n precision := by
  rw [List.getD_eq_getElem _ _ (by rw [output_length]; exact inside)]
  exact List.getElem_ofFn _

theorem output_bounds (csharp : Bool) (precision : Nat) : Bounded (compute csharp precision).values (cap precision).size := by
  intro value member
  obtain ⟨index,rfl⟩ := List.mem_ofFn.mp member
  exact cell_bits precision index precision (le_refl _)

theorem constant_one (csharp : Bool) (precision : Nat) (positive : 0 < precision) :
    (compute csharp precision).values.getD 0 0=1 := by
  rw [coefficient csharp precision 0 positive]
  simp only [cell,ite_true]

theorem source_coefficient (csharp : Bool) (precision n : Nat) (inside : n < precision) :
    (compute csharp precision).values.getD n 0=SEAEtaJUnit.e4Coefficient (R := Int) n := by
  rw [coefficient csharp precision n inside,source_cell]
  exact SEAEtaJUnit.source_e4_cell_correct precision n inside

theorem raw_update_bits (precision divisor index : Nat) (positive : 0 < precision)
    (hd : 0 < divisor) (entered : divisor < precision) (inside : index < rowCount precision divisor) :
    (cell precision (point divisor index) divisor+delta divisor).natAbs.size ≤ (cap precision).size := by
  have reached := every_prefix_bits precision divisor (index+1) (point divisor index) positive hd entered
    (row_point_inside precision divisor index positive inside) (by omega)
  have actual := row_step precision divisor index (point divisor index)
  simp only [ite_true,before_write precision divisor index hd] at actual
  rw [actual] at reached
  exact reached

end Cryptopals.SEAEtaE4Work
