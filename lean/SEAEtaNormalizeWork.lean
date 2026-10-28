import SEAEtaTrimWork

set_option autoImplicit false

/-! All row trims/copies, outer-container capacity moves and reversal.
Widths and heights are uniform incoming envelopes, instantiated from the
original eta parameters in the following composition. No returned-value
height, already-paid reverse fee or successful execution is supplied. -/
namespace Cryptopals.SEAEtaNormalizeWork

open SchoofCrtStepWork SEASeriesReductionWork

def appendWork (stored : Nat) : Nat :=
  2*(stored+1)+charge stored 1+charge (stored+1 : Nat) 0+8
def indexUnit (count : Nat) : Nat := (2*(count.size+2)+1)^2
def appendBudget (count : Nat) : Nat := 2*count+2*indexUnit count+8

structure Report where
  rows : List (List Int)
  pops : Nat
  checks : Nat
  work : Nat

def collect : List (List Int) → Nat → Report
  | [], _ => ⟨[],0,0,1⟩
  | row::rest, stored =>
      let first := SEAEtaTrimWork.compute row
      let later := collect rest (stored+1)
      ⟨first.values::later.rows,first.pops+later.pops,first.checks+later.checks,
        first.work+appendWork stored+later.work⟩

def reverseStage (count i : Nat) : Nat :=
  charge i 1+charge i count+charge (count-1-i : Nat) 1+12
def reverseWork (count : Nat) : Nat :=
  (∑ i∈Finset.range count,reverseStage count i)+charge count 1+charge count count+7
def reverseBudget (count : Nat) : Nat := count*(4*indexUnit count+12)+2*indexUnit count+7

def compute (input : List (List Int)) : Report :=
  let made := collect input 0
  ⟨made.rows.reverse,made.pops,made.checks,made.work+reverseWork input.length⟩

def InputsBounded (input : List (List Int)) (width bits : Nat) : Prop :=
  ∀ row∈input,row.length ≤ width ∧ Bounded row bits
def budget (count width bits : Nat) : Nat :=
  count*(SEAEtaTrimWork.budget width bits+appendBudget count)+1+reverseBudget count

theorem collect_values (input : List (List Int)) (stored : Nat) :
    (collect input stored).rows=input.map SEAEtaTrim.trim := by
  induction input generalizing stored with
  | nil => rfl
  | cons row rest ih =>
      change (SEAEtaTrimWork.compute row).values::(collect rest (stored+1)).rows=
        SEAEtaTrim.trim row::rest.map SEAEtaTrim.trim
      rw [SEAEtaTrimWork.values_exact,ih]

theorem values_exact (input : List (List Int)) : (compute input).rows=SEAEtaTrim.rows input := by
  change (collect input 0).rows.reverse=(input.map SEAEtaTrim.trim).reverse
  rw [collect_values]

theorem row_count (input : List (List Int)) : (compute input).rows.length=input.length := by
  rw [values_exact,SEAEtaTrim.rows_length]

theorem collect_counts (input : List (List Int)) (stored : Nat) :
    (collect input stored).pops+((collect input stored).rows.map List.length).sum=(input.map List.length).sum ∧
      (collect input stored).checks=(collect input stored).pops+input.length := by
  induction input generalizing stored with
  | nil => exact ⟨rfl,rfl⟩
  | cons row rest ih =>
      have first := SEAEtaTrimWork.source_counts row
      have later := ih (stored+1)
      change ((SEAEtaTrimWork.compute row).pops+(collect rest (stored+1)).pops)+
        ((SEAEtaTrimWork.compute row).values.length+((collect rest (stored+1)).rows.map List.length).sum)=
          row.length+(rest.map List.length).sum ∧
        (SEAEtaTrimWork.compute row).checks+(collect rest (stored+1)).checks=
          (SEAEtaTrimWork.compute row).pops+(collect rest (stored+1)).pops+(rest.length+1)
      omega

theorem coefficient_preserved (input : List (List Int)) (i n : Nat) (inside : i < input.length) :
    ((compute input).rows.getD i []).getD n 0=(input.getD (input.length-1-i) []).getD n 0 := by
  rw [values_exact]
  exact SEAEtaTrim.reversed_coefficient input i n inside

theorem append_cost (stored count : Nat) (inside : stored+1 ≤ count) : appendWork stored ≤ appendBudget count := by
  let b := count.size+2
  have a : stored.size ≤ b := (Nat.size_le_size (show stored ≤ count by omega)).trans (by omega)
  have c : (stored+1).size ≤ b := (Nat.size_le_size inside).trans (by omega)
  have zero : (0 : Int).natAbs.size ≤ b := by simp only [Int.natAbs_zero,Nat.size_zero,Nat.zero_le]
  have one : (1 : Int).natAbs.size ≤ b := by
    have size : (1 : Int).natAbs.size=1 := by decide
    omega
  have first := charge_bound stored 1 b (by simpa only [Int.natAbs_natCast] using a) one
  have second := charge_bound (stored+1 : Nat) 0 b (by simpa only [Int.natAbs_natCast] using c) zero
  change _ ≤ 2*count+2*(2*b+1)^2+8
  dsimp only [appendWork]
  omega

theorem row_budget_mono (small large bits : Nat) (within : small ≤ large) :
    SEAEtaTrimWork.budget small bits ≤ SEAEtaTrimWork.budget large bits := by
  have sizes := Nat.size_le_size within
  have unit : SEAEtaTrimWork.unitBound bits small.size ≤ SEAEtaTrimWork.unitBound bits large.size := by
    simp only [SEAEtaTrimWork.unitBound,pow_two]
    exact Nat.mul_le_mul (by omega) (by omega)
  have step : SEAEtaTrimWork.stepBudget bits small.size ≤ SEAEtaTrimWork.stepBudget bits large.size := by
    dsimp only [SEAEtaTrimWork.stepBudget]
    omega
  have outer := Nat.mul_le_mul (show small+1 ≤ large+1 by omega) step
  have cells := Nat.mul_le_mul_right (bits+1) within
  have copied := Nat.mul_le_mul within (show small*(bits+1)+SEAEtaTrimWork.unitBound bits small.size+6 ≤
      large*(bits+1)+SEAEtaTrimWork.unitBound bits large.size+6 by omega)
  dsimp only [SEAEtaTrimWork.budget,SEAEtaTrimWork.copyBudget]
  omega

theorem collect_cost (input : List (List Int)) (stored cap width bits : Nat)
    (bounded : InputsBounded input width bits) (room : stored+input.length ≤ cap) :
    (collect input stored).work ≤ input.length*(SEAEtaTrimWork.budget width bits+appendBudget cap)+1 := by
  induction input generalizing stored with
  | nil => simp only [collect,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons row rest ih =>
      simp only [List.length_cons] at room
      have rowBounds := bounded row List.mem_cons_self
      have first := (SEAEtaTrimWork.complete_cost row bits rowBounds.2).trans (row_budget_mono row.length width bits rowBounds.1)
      have added := append_cost stored cap (by omega)
      have later := ih (stored+1) (fun r member => bounded r (List.mem_cons_of_mem row member))
        (by omega)
      change (SEAEtaTrimWork.compute row).work+appendWork stored+(collect rest (stored+1)).work ≤ _
      rw [List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem reverse_stage_bound (count i : Nat) (inside : i < count) :
    reverseStage count i ≤ 4*indexUnit count+12 := by
  let b := count.size+2
  have hi : i.size ≤ b := (Nat.size_le_size (show i ≤ count by omega)).trans (by omega)
  have hc : count.size ≤ b := by omega
  have hr : (count-1-i).size ≤ b := (Nat.size_le_size (show count-1-i ≤ count by omega)).trans (by omega)
  have one : (1 : Int).natAbs.size ≤ b := by
    have size : (1 : Int).natAbs.size=1 := by decide
    omega
  have a := charge_bound i 1 b (by simpa only [Int.natAbs_natCast] using hi) one
  have c := charge_bound i count b (by simpa only [Int.natAbs_natCast] using hi) (by simpa only [Int.natAbs_natCast] using hc)
  have r := charge_bound (count-1-i : Nat) 1 b (by simpa only [Int.natAbs_natCast] using hr) one
  change _ ≤ 4*(2*b+1)^2+12
  dsimp only [reverseStage]
  omega

theorem reverse_cost (count : Nat) : reverseWork count ≤ reverseBudget count := by
  have loop := Finset.sum_le_sum (s := Finset.range count) (fun i member => reverse_stage_bound count i (Finset.mem_range.mp member))
  simp only [Finset.sum_const,Finset.card_range,nsmul_eq_mul,Nat.cast_id] at loop
  let b := count.size+2
  have hc : count.size ≤ b := by omega
  have one : (1 : Int).natAbs.size ≤ b := by
    have size : (1 : Int).natAbs.size=1 := by decide
    omega
  have first := charge_bound count 1 b (by simpa only [Int.natAbs_natCast] using hc) one
  have last := charge_bound count count b (by simpa only [Int.natAbs_natCast] using hc) (by simpa only [Int.natAbs_natCast] using hc)
  change charge count 1 ≤ indexUnit count at first
  change charge count count ≤ indexUnit count at last
  dsimp only [reverseWork,reverseBudget]
  omega

theorem complete_cost (input : List (List Int)) (width bits : Nat) (bounded : InputsBounded input width bits) :
    (compute input).work ≤ budget input.length width bits := by
  have collected := collect_cost input 0 input.length width bits bounded (by omega)
  have reversed := reverse_cost input.length
  dsimp only [compute,budget]
  omega

end Cryptopals.SEAEtaNormalizeWork
