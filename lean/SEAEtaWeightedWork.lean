import SEAEtaWeightedIndices

set_option autoImplicit false

/-! Complete weighted-row work. Ordinary products are never zero-skipped;
the exceptional source product and index subtraction are paid exactly when
their signed guard accepts. All normalization uses a derived raw bound. -/
namespace Cryptopals.SEAEtaWeightedWork

open SEASeriesReductionWork SEAEtaWeightedBounds SchoofCrtStepWork

def width (context : Context) (ell s stage firstBits secondBits : Nat) : Nat :=
  rawBits context ell s stage firstBits secondBits+firstBits+secondBits+scalarBits context ell s stage+ell.size+1
def unit (context : Context) (ell s stage firstBits secondBits : Nat) : Nat :=
  (2*width context ell s stage firstBits secondBits+1)^2

def readingCost (context : Context) (ell s v stage n : Nat) (first second : List Int) : Nat :=
  (first.getD (source ell v stage n) 0).natAbs.size+
    if entered ell v stage n then (second.getD (tailIndex ell v stage n) 0).natAbs.size+(scalar context ell s stage).natAbs.size else 0

def cellCost (context : Context) (ell s v stage precision n : Nat) (first second : List Int) : Nat :=
  SEAEtaWeightedIndices.indexCost ell v stage precision n+
    charge ell (first.getD (source ell v stage n) 0)+charge 0 (ordinary ell v stage n first)+
    (if entered ell v stage n then SEAEtaWeightedIndices.branchCost ell v stage n+
      charge (scalar context ell s stage) (second.getD (tailIndex ell v stage n) 0)+
      charge (ordinary ell v stage n first) (exceptional context ell s v stage n second)+2 else 0)+
    readingCost context ell s v stage n first second+cost context (raw context ell s v stage n first second)+12

def cellBudget (context : Context) (ell s v stage precision firstBits secondBits : Nat) : Nat :=
  9*SEAEtaWeightedIndices.unit ell v stage precision+4*unit context ell s stage firstBits secondBits+
    SEASeriesReductionWork.budget context (rawBits context ell s stage firstBits secondBits)+
    3*width context ell s stage firstBits secondBits+14

theorem reached_widths (context : Context) (ell s v stage n firstBits secondBits : Nat) (first second : List Int)
    (hf : Bounded first firstBits) (hr : Bounded second secondBits) :
    let b := width context ell s stage firstBits secondBits
    (first.getD (source ell v stage n) 0).natAbs.size≤b ∧
    (second.getD (tailIndex ell v stage n) 0).natAbs.size≤b ∧ (scalar context ell s stage).natAbs.size≤b ∧
    (ordinary ell v stage n first).natAbs.size≤b ∧ (exceptional context ell s v stage n second).natAbs.size≤b ∧
    (ell : Int).natAbs.size≤b := by
  have a := getD_bits first firstBits (source ell v stage n) hf
  have b := getD_bits second secondBits (tailIndex ell v stage n) hr
  have c := scalar_bounds context ell s stage
  have d := ordinary_bits ell v stage n firstBits first hf
  have e := exceptional_bits context ell s v stage n secondBits second hr
  simp only [Int.natAbs_natCast]
  dsimp only [width,rawBits]
  omega

theorem cell_cost (context : Context) (ell s v stage precision n firstBits secondBits : Nat) (first second : List Int)
    (positive : 0<ell) (inside : n<precision) (hf : Bounded first firstBits) (hr : Bounded second secondBits) :
    cellCost context ell s v stage precision n first second≤cellBudget context ell s v stage precision firstBits secondBits := by
  have widths := reached_widths context ell s v stage n firstBits secondBits first second hf hr
  dsimp only at widths
  have a := charge_bound (ell : Int) (first.getD (source ell v stage n) 0) _ widths.2.2.2.2.2 widths.1
  have b := charge_bound 0 (ordinary ell v stage n first) _ (by simp) widths.2.2.2.1
  have c := charge_bound (scalar context ell s stage) (second.getD (tailIndex ell v stage n) 0) _ widths.2.2.1 widths.2.1
  have d := charge_bound (ordinary ell v stage n first) (exceptional context ell s v stage n second) _ widths.2.2.2.1 widths.2.2.2.2.1
  have index := SEAEtaWeightedIndices.index_cost ell v stage precision n positive inside
  have branch := SEAEtaWeightedIndices.branch_cost ell v stage precision n positive inside
  have reduced := SEASeriesReductionWork.complete_cost context _ _ (raw_bits context ell s v stage n firstBits secondBits first second hf hr)
  dsimp only [cellCost,readingCost,cellBudget,unit]
  split <;> omega

def setupCost (ell s v stage : Nat) : Nat :=
  charge stage v+charge (stage*v : Nat) ell+charge s stage+charge stage 0+7

structure Report where
  values : List Int
  work : Nat

def compute (context : Context) (ell s v stage precision : Nat) (first second : List Int) : Report :=
  ⟨values context ell s v stage precision first second,
    (scalarReport context ell s stage).work+setupCost ell s v stage+precision+8+
      (∑ n∈Finset.range precision,cellCost context ell s v stage precision n first second)+charge precision precision+1⟩

def budget (context : Context) (ell s v stage precision firstBits secondBits : Nat) : Nat :=
  SEASeriesPowerWork.entryBudget context 1 (s*stage) ell.size+setupCost ell s v stage+precision+8+
    precision*cellBudget context ell s v stage precision firstBits secondBits+charge precision precision+1

theorem complete_cost (context : Context) (ell s v stage precision firstBits secondBits : Nat) (first second : List Int)
    (positive : 0<ell) (hf : Bounded first firstBits) (hr : Bounded second secondBits) :
    (compute context ell s v stage precision first second).work≤budget context ell s v stage precision firstBits secondBits := by
  have scalar := scalar_cost context ell s stage
  have summed := Finset.sum_le_sum (fun n (member : n∈Finset.range precision) =>
    cell_cost context ell s v stage precision n firstBits secondBits first second positive (Finset.mem_range.mp member) hf hr)
  simp only [Finset.sum_const,Finset.card_range,nsmul_eq_mul,Nat.cast_id] at summed
  dsimp only [compute,budget] at *
  omega

theorem output_length (context : Context) (ell s v stage precision : Nat) (first second : List Int) :
    (compute context ell s v stage precision first second).values.length=precision := SEAEtaWeightedBounds.output_length context _ _ _ _ _ _ _

theorem output_bounds (context : Context) (ell s v stage precision firstBits secondBits : Nat) (first second : List Int)
    (hf : Bounded first firstBits) (hr : Bounded second secondBits) :
    Bounded (compute context ell s v stage precision first second).values (outputBits context (rawBits context ell s stage firstBits secondBits)) :=
  SEAEtaWeightedBounds.output_bounds context ell s v stage precision firstBits secondBits first second hf hr

theorem coefficient (context : Context) (ell s v stage precision n : Nat) (first second : List Int) (inside : n<precision) :
    (compute context ell s v stage precision first second).values.getD n 0=normalize context (raw context ell s v stage n first second) :=
  SEAEtaWeightedBounds.coefficient context ell s v stage precision n first second inside

end Cryptopals.SEAEtaWeightedWork
