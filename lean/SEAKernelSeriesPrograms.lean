import SEACoefficientDirectLoopWork
import SEACoefficientScalarCompletion
import SEACoefficientRowsMeaning
import SEACoefficientBufferWork

set_option autoImplicit false
set_option Elab.async false

/-! Once-only logarithm/exponential array programs in the kernel constructor.
The source rows are the already checked integer schedules. Each iteration
also pays for its array write, guard and increment. Initialization reserves
the final guard, including for an empty loop or a failed arithmetic prefix.
No failed result is replaced by the field's total inverse. -/
namespace Cryptopals.SEAKernelSeriesPrograms

open SchoofCrtStepWork

abbrev Cells := SEACoefficientDirectLoopWork.Cells
abbrev Canonical := SEACoefficientDirectLoopWork.Canonical

def counterBudget (capacity : Nat) : Nat := (2*(capacity.size+2)+1)^2

def control (degree index : Nat) : Nat := charge index degree+charge index 1+6

def logInitial (csharp : Bool) (p : Nat) (coordinateSum : Int) : Cells :=
  Function.update (fun _ => 0) 1 (SEAFieldScalarWork.normalize csharp p (-coordinateSum))

def logPrepare (csharp : Bool) (p degree : Nat) (coordinateSum : Int) : SEAWorkResult.Result Cells :=
  ⟨some (logInitial csharp p coordinateSum),SEAFieldScalarWork.normalizeCost csharp p (-coordinateSum)+
    charge coordinateSum 0+(degree+1)+charge degree 1+charge degree degree+8⟩

def logStep (csharp : Bool) (p ell degree index : Nat) (source target cells : Cells) : SEAWorkResult.Result Cells :=
  let done := SEACoefficientRowsWork.logarithm csharp p ell index source target
  ⟨done.value.map (fun answer => Function.update cells (index+1) (answer 16)),done.work+control degree index⟩

def logRows (csharp : Bool) (p ell degree : Nat) (coordinateSum : Int) (source target : Cells) :
    Nat → SEAWorkResult.Result Cells
  | 0 => logPrepare csharp p degree coordinateSum
  | count+1 => SEAWorkResult.bind (logRows csharp p ell degree coordinateSum source target count)
      (logStep csharp p ell degree (count+1) source target)

def logarithm (csharp : Bool) (p ell degree : Nat) (coordinateSum : Int) (source target : Cells) :
    SEAWorkResult.Result Cells := logRows csharp p ell degree coordinateSum source target (degree-1)

def logPrepareBudget (p inputBits degree : Nat) : Nat :=
  SEAFieldScalarWork.normalizeBudget p inputBits+(2*(inputBits+degree.size+2)+1)^2+
    2*counterBudget degree+degree+9

def logBudget (p inputBits ell degree count : Nat) : Nat :=
  logPrepareBudget p inputBits degree+count*(SEACoefficientRowsWork.logBudget p 0 ell+2*counterBudget ell+7)

def expInitial : Cells := fun i => if i=0 then 1 else 0

def expEvents (csharp : Bool) (degree : Nat) : List SEACoefficientBufferWork.Event :=
  if csharp then [.fill (degree+1),.write] else [.fill 1,.fill degree,.copy (degree+1)]

def expPrepareWork (csharp : Bool) (degree : Nat) : Nat :=
  ((expEvents csharp degree).map SEACoefficientBufferWork.price).sum+charge degree 1+charge degree degree+8

def expPrepare (csharp : Bool) (degree : Nat) : SEAWorkResult.Result Cells :=
  ⟨some expInitial,expPrepareWork csharp degree⟩

def expStep (csharp : Bool) (p degree index : Nat) (logarithm cells : Cells) : SEAWorkResult.Result Cells :=
  let done := SEACoefficientRowsWork.exponential csharp p index logarithm cells
  ⟨done.value.map (fun answer => Function.update cells index (answer 8)),done.work+control degree index⟩

def expRows (csharp : Bool) (p degree : Nat) (logarithm : Cells) : Nat → SEAWorkResult.Result Cells
  | 0 => expPrepare csharp degree
  | count+1 => SEAWorkResult.bind (expRows csharp p degree logarithm count)
      (expStep csharp p degree (count+1) logarithm)

def exponential (csharp : Bool) (p degree : Nat) (logarithm : Cells) : SEAWorkResult.Result Cells :=
  expRows csharp p degree logarithm degree

def expPrepareBudget (degree : Nat) : Nat := 3*degree+2*counterBudget degree+14

def expBudget (p degree count : Nat) : Nat :=
  expPrepareBudget degree+count*(SEACoefficientRowsWork.expBudget p 0 degree+2*counterBudget degree+7)

theorem comparison_cost (capacity left right : Nat) (hl : left ≤ capacity) (hr : right ≤ capacity) :
    charge left right ≤ counterBudget capacity := by
  apply charge_bound left right (capacity.size+2)
  · simp only [Int.natAbs_natCast]; exact (Nat.size_le_size hl).trans (by omega)
  · simp only [Int.natAbs_natCast]; exact (Nat.size_le_size hr).trans (by omega)

theorem advance_cost (capacity index : Nat) (within : index ≤ capacity) :
    charge index 1 ≤ counterBudget capacity := by
  apply charge_bound index 1 (capacity.size+2)
  · simp only [Int.natAbs_natCast]; exact (Nat.size_le_size within).trans (by omega)
  · change 1 ≤ capacity.size+2; omega

theorem control_cost (capacity degree index : Nat) (hd : degree ≤ capacity) (hi : index ≤ capacity) :
    control degree index ≤ 2*counterBudget capacity+6 := by
  have compare := comparison_cost capacity index degree hi hd
  have advance := advance_cost capacity index hi
  unfold control
  omega

theorem log_initial_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (coordinateSum : Int) :
    Canonical p (logInitial csharp p coordinateSum) :=
  SEACoefficientDirectLoopWork.update_canonical p (fun _ => 0)
    (SEACoefficientDirectLoopWork.initial_canonical p positive) 1 _
    (SEAFieldScalarWork.normalize_canonical csharp p positive _)

theorem log_prepare_cost (csharp : Bool) (p inputBits degree : Nat) (positive : 0<p)
    (coordinateSum : Int) (fits : coordinateSum.natAbs.size ≤ inputBits) :
    (logPrepare csharp p degree coordinateSum).work ≤ logPrepareBudget p inputBits degree := by
  have normalized := SEAFieldScalarWork.normalize_complete_cost csharp p inputBits positive (-coordinateSum)
    (by simpa only [Int.natAbs_neg] using fits)
  have negated := charge_bound coordinateSum 0 (inputBits+degree.size+2) (by omega) (by simp)
  have increment := advance_cost degree degree (Nat.le_refl _)
  have lastGuard := comparison_cost degree degree degree (Nat.le_refl _) (Nat.le_refl _)
  dsimp only [logPrepare,logPrepareBudget]
  omega

theorem exp_initial_canonical (p : Nat) (large : 1<p) : Canonical p expInitial := by
  intro i
  unfold expInitial
  split <;> constructor <;> norm_num <;> omega

theorem exp_container_work (degree : Nat) :
    ((expEvents false degree).map SEACoefficientBufferWork.price).sum=3*degree+6 ∧
      ((expEvents true degree).map SEACoefficientBufferWork.price).sum=degree+3 := by
  simp [expEvents,SEACoefficientBufferWork.price]
  omega

theorem exp_prepare_cost (csharp : Bool) (degree : Nat) :
    (expPrepare csharp degree).work ≤ expPrepareBudget degree := by
  have containers := exp_container_work degree
  have increment := advance_cost degree degree (Nat.le_refl _)
  have lastGuard := comparison_cost degree degree degree (Nat.le_refl _) (Nat.le_refl _)
  unfold expPrepare expPrepareWork expPrepareBudget
  cases csharp <;> dsimp only
  · rw [containers.1]; omega
  · rw [containers.2]; omega

theorem log_failed_prefix_kept (csharp : Bool) (p ell degree count : Nat) (coordinateSum : Int) (source target : Cells)
    (failed : (logRows csharp p ell degree coordinateSum source target count).value=none) :
    logRows csharp p ell degree coordinateSum source target (count+1)=
      ⟨none,(logRows csharp p ell degree coordinateSum source target count).work+1⟩ :=
  SEAWorkResult.bind_failure _ _ failed

theorem exp_failed_prefix_kept (csharp : Bool) (p degree count : Nat) (logarithm : Cells)
    (failed : (expRows csharp p degree logarithm count).value=none) :
    expRows csharp p degree logarithm (count+1)=⟨none,(expRows csharp p degree logarithm count).work+1⟩ :=
  SEAWorkResult.bind_failure _ _ failed

end Cryptopals.SEAKernelSeriesPrograms
