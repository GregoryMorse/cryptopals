import SEAKernelResidualRow
import SEAKernelNormalizeWork

set_option autoImplicit false
set_option Elab.async false

/-! One complete inner residual scan, with a fixed saved pivot. In
particular, overwriting its first slot never changes the pivot used by
later cells. All writes, guard/increment/index arithmetic and the final
guard are retained. Canonical invariants are derived from normalization. -/
namespace Cryptopals.SEAKernelResidualLoop

open SEAKernelSeriesPrograms

structure Report where
  cells : Cells
  work : Nat

def width (degree shift : Nat) : Nat := degree+1-shift

def run (csharp : Bool) (p degree shift : Nat) (pivot : Int) (power : List Int) (before : Cells) : Nat → Report
  | 0 => ⟨before,SchoofCrtStepWork.charge 0 (width degree shift)+
      SchoofCrtStepWork.charge (width degree shift) (width degree shift)+4⟩
  | count+1 =>
      let earlier := run csharp p degree shift pivot power before count
      let done := SEAKernelResidualRow.compute csharp p (earlier.cells (shift+count)) pivot (power.getD count 0)
      ⟨Function.update earlier.cells (shift+count) done.value,
        earlier.work+done.work+SchoofCrtStepWork.charge shift count+control (width degree shift) count+4⟩

def budget (p degree count : Nat) : Nat := 2*counterBudget (degree+1)+4+
  count*(SEAKernelResidualRow.budget p p.size+3*counterBudget (degree+1)+10)

attribute [local irreducible] SEAKernelResidualRow.compute SEAKernelResidualRow.budget counterBudget

theorem source_indices (degree shift count : Nat) (properShift : shift ≤ degree) (inside : count < width degree shift) :
    count ≤ degree ∧ shift+count ≤ degree ∧ count+1 ≤ degree+1 ∧ shift+count+1 ≤ degree+1 := by
  unfold width at inside
  omega

theorem run_canonical (csharp : Bool) (p degree shift : Nat) (positive : 0<p)
    (pivot : Int) (power : List Int) (before : Cells) (valid : Canonical p before) (count : Nat) :
    Canonical p (run csharp p degree shift pivot power before count).cells := by
  induction count with
  | zero => exact valid
  | succ count ih =>
    change Canonical p (Function.update (run csharp p degree shift pivot power before count).cells (shift+count)
      (SEAKernelResidualRow.compute csharp p ((run csharp p degree shift pivot power before count).cells (shift+count))
        pivot (power.getD count 0)).value)
    exact SEACoefficientDirectLoopWork.update_canonical p _ ih (shift+count) _
      (SEAKernelResidualRow.result_canonical csharp p positive _ pivot _)

theorem complete_cost (csharp : Bool) (p degree shift count : Nat) (positive : 0<p)
    (properShift : shift ≤ degree) (within : count ≤ width degree shift) (pivot : Int)
    (pivotCanonical : 0 ≤ pivot ∧ pivot<p) (power : List Int) (powerCanonical : SEAKernelNormalizeWork.Canonical p power)
    (before : Cells) (valid : Canonical p before) :
    (run csharp p degree shift pivot power before count).work ≤ budget p degree count := by
  induction count with
  | zero =>
    have first := comparison_cost (degree+1) 0 (width degree shift) (by omega) (by unfold width; omega)
    simp only [Nat.cast_zero] at first
    have last := comparison_cost (degree+1) (width degree shift) (width degree shift) (by unfold width; omega) (by unfold width; omega)
    change SchoofCrtStepWork.charge 0 (width degree shift)+SchoofCrtStepWork.charge (width degree shift) (width degree shift)+4 ≤ _
    simp only [budget,Nat.zero_mul,Nat.add_zero]
    omega
  | succ count ih =>
    have earlier := ih (by omega)
    have indices := source_indices degree shift count properShift (by omega)
    have canonical := run_canonical csharp p degree shift positive pivot power before valid count
    have incoming := SchoofCrtStepWork.canonical_bits _ p p.size (canonical (shift+count)) (Nat.le_refl _)
    have saved := SchoofCrtStepWork.canonical_bits pivot p p.size pivotCanonical (Nat.le_refl _)
    have entry := SchoofCrtStepWork.canonical_bits _ p p.size
      (SEAKernelNormalizeWork.canonical_getD p positive power powerCanonical count) (Nat.le_refl _)
    have row := SEAKernelResidualRow.complete_cost csharp p p.size positive
      ((run csharp p degree shift pivot power before count).cells (shift+count)) pivot (power.getD count 0) incoming saved entry
    have address := comparison_cost (degree+1) shift count (by omega) (by omega)
    have controls := control_cost (degree+1) (width degree shift) count (by unfold width; omega) (by omega)
    rw [run]
    dsimp only
    simp only [budget,Nat.add_mul,Nat.one_mul] at *
    omega

theorem untouched (csharp : Bool) (p degree shift : Nat) (pivot : Int) (power : List Int) (before : Cells)
    (count i : Nat) (outside : i<shift ∨ shift+count ≤ i) :
    (run csharp p degree shift pivot power before count).cells i=before i := by
  induction count with
  | zero => rfl
  | succ count ih =>
    rw [run]
    dsimp only
    rw [Function.update_of_ne (by omega : i≠shift+count)]
    exact ih (by omega)

theorem next_cell_unmodified (csharp : Bool) (p degree shift : Nat) (pivot : Int) (power : List Int) (before : Cells)
    (count : Nat) : (run csharp p degree shift pivot power before count).cells (shift+count)=before (shift+count) :=
  untouched csharp p degree shift pivot power before count (shift+count) (Or.inr (Nat.le_refl _))

end Cryptopals.SEAKernelResidualLoop
