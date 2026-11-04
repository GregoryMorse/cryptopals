import SEAKernelResidualLoop
import SEAKernelPowerPrograms

set_option autoImplicit false
set_option Elab.async false

/-! The literal descending kernel elimination, represented by its increasing
shift. At shift s it writes kernel[d-s], saves residual[s] once and scans
all d+1-s retained cells. Initialization includes the residual clone and
zero kernel allocation; all rejected final outputs are priced later. -/
namespace Cryptopals.SEAKernelExtractionPrograms

open SEAKernelSeriesPrograms

structure State where
  residual : Cells
  kernel : Cells

structure Report where
  state : State
  work : Nat

def initial (target : Cells) : State := ⟨target,fun _ => 0⟩

def initialWork (degree : Nat) : Nat :=
  3*(degree+1)+SchoofCrtStepWork.charge degree 1+2*counterBudget (degree+1)+12

def outerControl (degree shift : Nat) : Nat :=
  SchoofCrtStepWork.charge degree (degree-shift : Nat)+SchoofCrtStepWork.charge (degree-shift : Nat) 0+
    SchoofCrtStepWork.charge (degree-shift : Nat) 1+8

def step (csharp : Bool) (p degree shift : Nat) (powers : Nat → List Int) (before : State) : Report :=
  let pivot := before.residual shift
  let done := SEAKernelResidualLoop.run csharp p degree shift pivot (powers (degree-shift)) before.residual
    (SEAKernelResidualLoop.width degree shift)
  ⟨⟨done.cells,Function.update before.kernel (degree-shift) pivot⟩,done.work+outerControl degree shift+6⟩

def run (csharp : Bool) (p degree : Nat) (powers : Nat → List Int) (target : Cells) : Nat → Report
  | 0 => ⟨initial target,initialWork degree⟩
  | count+1 =>
      let before := run csharp p degree powers target count
      let done := step csharp p degree count powers before.state
      ⟨done.state,before.work+done.work+1⟩

def initialBudget (degree : Nat) : Nat :=
  3*(degree+1)+3*counterBudget (degree+1)+12

def stepBudget (p degree : Nat) : Nat :=
  SEAKernelResidualLoop.budget p degree (degree+1)+3*counterBudget (degree+1)+14

def budget (p degree count : Nat) : Nat := initialBudget degree+count*(stepBudget p degree+1)

def Valid (p : Nat) (state : State) : Prop := Canonical p state.residual ∧ Canonical p state.kernel

def PowersValid (p degree : Nat) (powers : Nat → List Int) : Prop :=
  ∀ index, index ≤ degree → (powers index).length=degree+1 ∧ SEAKernelNormalizeWork.Canonical p (powers index)

attribute [local irreducible] SEAKernelResidualLoop.run SEAKernelResidualLoop.budget counterBudget
attribute [local irreducible] stepBudget initialBudget

theorem initial_cost (degree : Nat) : initialWork degree ≤ initialBudget degree := by
  have addition := advance_cost (degree+1) degree (by omega)
  unfold initialWork initialBudget
  omega

theorem initial_valid (p : Nat) (positive : 0<p) (target : Cells) (valid : Canonical p target) : Valid p (initial target) :=
  ⟨valid,SEACoefficientDirectLoopWork.initial_canonical p positive⟩

theorem outer_control_cost (degree shift : Nat) (within : shift ≤ degree) :
    outerControl degree shift ≤ 3*counterBudget (degree+1)+8 := by
  have subtract := comparison_cost (degree+1) degree (degree-shift) (by omega) (by omega)
  have guard := comparison_cost (degree+1) (degree-shift) 0 (by omega) (by omega)
  simp only [Nat.cast_zero] at guard
  have decrement := advance_cost (degree+1) (degree-shift) (by omega)
  unfold outerControl
  omega

theorem step_valid (csharp : Bool) (p degree shift : Nat) (positive : 0<p) (powers : Nat → List Int)
    (before : State) (valid : Valid p before) : Valid p (step csharp p degree shift powers before).state := by
  refine ⟨SEAKernelResidualLoop.run_canonical csharp p degree shift positive _ _ _ valid.1 _,?_⟩
  exact SEACoefficientDirectLoopWork.update_canonical p before.kernel valid.2 (degree-shift) _ (valid.1 shift)

theorem step_cost (csharp : Bool) (p degree shift : Nat) (positive : 0<p) (within : shift ≤ degree)
    (powers : Nat → List Int) (powersValid : PowersValid p degree powers) (before : State) (valid : Valid p before) :
    (step csharp p degree shift powers before).work ≤ stepBudget p degree := by
  have rows := SEAKernelResidualLoop.complete_cost csharp p degree shift (SEAKernelResidualLoop.width degree shift) positive
    within (Nat.le_refl _) (before.residual shift) (valid.1 shift) (powers (degree-shift))
    (powersValid (degree-shift) (by omega)).2 before.residual valid.1
  have controls := outer_control_cost degree shift within
  have count : SEAKernelResidualLoop.width degree shift ≤ degree+1 := by unfold SEAKernelResidualLoop.width; omega
  have scaled := Nat.mul_le_mul_right
    (SEAKernelResidualRow.budget p p.size+3*counterBudget (degree+1)+10) count
  unfold SEAKernelResidualLoop.budget at rows
  change (SEAKernelResidualLoop.run csharp p degree shift (before.residual shift) (powers (degree-shift)) before.residual
    (SEAKernelResidualLoop.width degree shift)).work+outerControl degree shift+6 ≤ _
  unfold stepBudget SEAKernelResidualLoop.budget
  omega

theorem run_valid (csharp : Bool) (p degree : Nat) (positive : 0<p) (powers : Nat → List Int) (target : Cells)
    (valid : Canonical p target) (count : Nat) : Valid p (run csharp p degree powers target count).state := by
  induction count with
  | zero => exact initial_valid p positive target valid
  | succ count ih => exact step_valid csharp p degree count positive powers _ ih

theorem complete_cost (csharp : Bool) (p degree count : Nat) (positive : 0<p) (within : count ≤ degree+1)
    (powers : Nat → List Int) (powersValid : PowersValid p degree powers) (target : Cells) (valid : Canonical p target) :
    (run csharp p degree powers target count).work ≤ budget p degree count := by
  induction count with
  | zero => simpa only [run,budget,Nat.zero_mul,Nat.add_zero] using initial_cost degree
  | succ count ih =>
    have earlier := ih (by omega)
    have now := step_cost csharp p degree count positive (by omega) powers powersValid _
      (run_valid csharp p degree positive powers target valid count)
    rw [run]
    dsimp only
    simp only [budget,Nat.add_mul,Nat.one_mul] at *
    omega

theorem written_kernel_cell (csharp : Bool) (p degree shift : Nat) (powers : Nat → List Int) (before : State) :
    (step csharp p degree shift powers before).state.kernel (degree-shift)=before.residual shift :=
  Function.update_self _ _ _

theorem other_kernel_cell (csharp : Bool) (p degree shift : Nat) (powers : Nat → List Int) (before : State)
    (i : Nat) (different : i≠degree-shift) : (step csharp p degree shift powers before).state.kernel i=before.kernel i :=
  Function.update_of_ne different _ _

end Cryptopals.SEAKernelExtractionPrograms
