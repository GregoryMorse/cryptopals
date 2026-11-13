import SEAPendingIndexMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Original-observation bounds for the complete pending-index pass,
stable manual sort, native array reads, output copies and verified skip.
No observed sorted length or supplied cheap ordering callback is a premise. -/
namespace Cryptopals.SEAPendingIndexWork

open SEAControllerFallback SEAPendingIndexProgram SchoofCrtStepWork

def bits (observations : List Observation) : Nat := observations.length.size+2+SEACrtOrderingWork.keyBits observations
def scanUnit (width : Nat) : Nat := 5*(2*width+1)^2+12
def scanBudget (width count : Nat) : Nat := (count+1)*scanUnit width

def budget (observations : List Observation) : Nat :=
  scanBudget (bits observations) observations.length +
    SEACrtOrderingWork.rowsBudget (bits observations) observations.length observations.length +
    observations.length^2*arrayReadBudget observations.length + 2*observations.length+8

theorem scan_key_bounds (capacity index : Nat) (observations : List Observation) (width : Nat)
    (bounded : ∀ item ∈ observations, (SEACrtOrderingWork.key item).size ≤ width) :
    ∀ row ∈ (scan capacity index observations).rows, (SEACrtOrderingWork.key row).size ≤ width := by
  intro row member
  rw [scan_values] at member
  obtain ⟨⟨item, position⟩, selected, same⟩ := List.mem_map.mp member
  have original := List.mem_zipIdx (List.mem_filter.mp selected).1
  have belongs : item ∈ observations := by
    rw [original.2.2]
    exact List.getElem_mem _
  rw [← same]
  exact bounded item belongs

theorem scan_complete_cost (capacity index : Nat) (observations : List Observation) (width : Nat)
    (within : index+observations.length ≤ capacity) (capacityBits : capacity.size+2 ≤ width)
    (bounded : ∀ item ∈ observations, (SEACrtOrderingWork.key item).size ≤ width) :
    (scan capacity index observations).work ≤ scanBudget width observations.length := by
  induction observations generalizing index with
  | nil =>
      have indexBits := (Nat.size_le_size (by simpa using within : index ≤ capacity)).trans (by omega : capacity.size ≤ width)
      have compared := charge_bound (index : Int) capacity width (by simpa only [Int.natAbs_natCast] using indexBits)
        (by simp only [Int.natAbs_natCast]; omega)
      dsimp only [scan, scanBudget, scanUnit, List.length_nil]
      omega
  | cons item rest ih =>
      have indexBits := (Nat.size_le_size (by simp only [List.length_cons] at within; omega : index ≤ capacity)).trans (by omega : capacity.size ≤ width)
      have compared := charge_bound (index : Int) capacity width (by simpa only [Int.natAbs_natCast] using indexBits)
        (by simp only [Int.natAbs_natCast]; omega)
      have increment := charge_bound (index : Int) 1 width (by simpa only [Int.natAbs_natCast] using indexBits)
        (by change 1 ≤ width; omega)
      have tested := charge_bound (item.candidates.length : Int) 1 width
        (by simpa only [Int.natAbs_natCast, SEACrtOrderingWork.key] using bounded item List.mem_cons_self) (by change 1 ≤ width; omega)
      have copied := charge_bound (index : Int) 0 width (by simpa only [Int.natAbs_natCast] using indexBits) (by simp)
      have later := ih (index+1) (by simp only [List.length_cons] at within; omega)
        (fun item member => bounded item (List.mem_cons_of_mem _ member))
      rw [scan]
      split <;> dsimp only <;> unfold scanBudget scanUnit at later ⊢ <;>
        simp only [List.length_cons, Nat.add_mul, Nat.one_mul] at later ⊢ <;> omega

theorem sort_original_cost (observations : List Observation) :
    (SEACrtOrderingWork.sort observations.length (scan observations.length 0 observations).rows).work ≤
      SEACrtOrderingWork.rowsBudget (bits observations) observations.length observations.length := by
  have length : (scan observations.length 0 observations).rows.length ≤ observations.length := by
    rw [scan_values]
    exact tagged_length 0 observations
  have bounded := scan_key_bounds observations.length 0 observations (bits observations)
    (fun item member => (SEACrtOrderingWork.key_bits observations item member).trans (by unfold bits; omega))
  have sorted := SEACrtOrderingWork.sort_complete_cost observations.length (bits observations)
    (scan observations.length 0 observations).rows length bounded
  have monotone : SEACrtOrderingWork.rowsBudget (bits observations) observations.length
      (scan observations.length 0 observations).rows.length ≤
      SEACrtOrderingWork.rowsBudget (bits observations) observations.length observations.length := by
    unfold SEACrtOrderingWork.rowsBudget
    exact Nat.add_le_add_right (Nat.mul_le_mul_right _ length) 1
  exact sorted.trans monotone

theorem complete_cost (verified : Bool) (observations : List Observation) :
    (compute verified observations).work ≤ budget observations := by
  have selected := scan_complete_cost observations.length 0 observations (bits observations) (by omega) (by unfold bits; omega)
    (fun item member => (SEACrtOrderingWork.key_bits observations item member).trans (by unfold bits; omega))
  have sorted := sort_original_cost observations
  have length : (scan observations.length 0 observations).rows.length ≤ observations.length := by
    rw [scan_values]
    exact tagged_length 0 observations
  have comparisons := SEACrtOrderingWork.sort_comparisons observations.length (scan observations.length 0 observations).rows
  have count : (SEACrtOrderingWork.sort observations.length (scan observations.length 0 observations).rows).comparisons ≤ observations.length^2 := by
    nlinarith
  have reads := Nat.mul_le_mul_right (arrayReadBudget observations.length) count
  unfold compute
  dsimp only
  split <;> dsimp only [budget] <;> omega

end Cryptopals.SEAPendingIndexWork
