import SEAKernelMultiplyWork
import SEAEtaPowerStreams
import SEAElkiesKernelSeriesExtraction

set_option autoImplicit false
set_option Elab.async false

/-! Actual one/unit buffers feeding the retained-power table. The unit
buffer is [1,0] followed by the source coefficients after their zero cell.
The common copy reserve covers Python's slice plus concatenation and C#'s
spread/enumerator path. It prices buffer slots, not allocator internals. -/
namespace Cryptopals.SEAKernelPowerBuffers

def one (degree : Nat) : List Int := List.ofFn (fun i : Fin (degree+1) => if i.val=0 then 1 else 0)

def unit (coefficients : List Int) : List Int := 1::0::coefficients.drop 1

def unitEvents (degree : Nat) : List SEACoefficientBufferWork.Event :=
  [.copy (degree-1),.fill 2,.copy (degree+1)]

def unitWork (degree : Nat) : Nat :=
  ((unitEvents degree).map SEACoefficientBufferWork.price).sum+
    SchoofCrtStepWork.charge degree 1+SchoofCrtStepWork.charge degree degree+16

def unitBudget (degree : Nat) : Nat := 4*degree+2*SEAKernelSeriesPrograms.counterBudget degree+23

theorem one_length (degree : Nat) : (one degree).length=degree+1 := List.length_ofFn

theorem one_coefficient (degree n : Nat) (within : n<degree+1) :
    (one degree).getD n 0=if n=0 then 1 else 0 := by
  rw [List.getD_eq_getElem _ _ (by rw [one_length]; exact within)]
  exact List.getElem_ofFn _

theorem one_canonical (p degree : Nat) (large : 1<p) : SEAKernelNormalizeWork.Canonical p (one degree) := by
  intro value member
  obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
  split_ifs <;> constructor <;> norm_num <;> omega

theorem one_field (p degree n : Nat) (within : n<degree+1) :
    ((one degree).getD n 0 : ZMod p)=SEAEtaPowerStreams.oneStream n := by
  rw [one_coefficient degree n within]
  by_cases zero : n=0 <;> simp [SEAEtaPowerStreams.oneStream,zero]

theorem unit_length (degree : Nat) (positive : 1 ≤ degree) (coefficients : List Int) (length : coefficients.length=degree) :
    (unit coefficients).length=degree+1 := by
  cases coefficients with
  | nil => simp only [List.length_nil] at length; omega
  | cons head tail =>
    have sourceLength : tail.length+1=degree := length
    change tail.length+1+1=degree+1
    omega

theorem unit_canonical (p : Nat) (large : 1<p) (coefficients : List Int)
    (valid : SEAKernelNormalizeWork.Canonical p coefficients) : SEAKernelNormalizeWork.Canonical p (unit coefficients) := by
  have tail : ∀ value∈coefficients.drop 1, 0 ≤ value ∧ value<p := by
    intro value member
    cases coefficients with
    | nil => simp at member
    | cons head rest => exact valid value (List.mem_cons_of_mem head member)
  intro value member
  simp only [unit,List.mem_cons] at member
  rcases member with rfl | rfl | inside
  · exact ⟨by norm_num,by exact_mod_cast large⟩
  · exact ⟨le_refl _,by exact_mod_cast (show 0<p by omega)⟩
  · exact tail value inside

theorem unit_field (p : Nat) [Fact (Nat.Prime p)] (coefficients : List Int) (n : Nat) :
    ((unit coefficients).getD n 0 : ZMod p)=SEAElkiesKernelSeriesExtraction.wpUnit
      (fun k => (coefficients.getD k 0 : ZMod p)) n := by
  cases n with
  | zero => simp [unit,SEAElkiesKernelSeriesExtraction.wpUnit]
  | succ n =>
    cases n with
    | zero => simp [unit,SEAElkiesKernelSeriesExtraction.wpUnit]
    | succ n => cases coefficients <;> rfl

theorem unit_events_bound (degree : Nat) :
    ((unitEvents degree).map SEACoefficientBufferWork.price).sum ≤ 4*degree+7 := by
  simp only [unitEvents,List.map_cons,List.map_nil,List.sum_cons,List.sum_nil,SEACoefficientBufferWork.price]
  omega

theorem unit_events_exact (degree : Nat) (positive : 1 ≤ degree) :
    ((unitEvents degree).map SEACoefficientBufferWork.price).sum=4*degree+5 := by
  simp only [unitEvents,List.map_cons,List.map_nil,List.sum_cons,List.sum_nil,SEACoefficientBufferWork.price]
  omega

theorem unit_complete_cost (degree : Nat) : unitWork degree ≤ unitBudget degree := by
  have containers := unit_events_bound degree
  have first := SEAKernelSeriesPrograms.advance_cost degree degree (Nat.le_refl _)
  have second := SEAKernelSeriesPrograms.comparison_cost degree degree degree (Nat.le_refl _) (Nat.le_refl _)
  unfold unitWork unitBudget
  omega

end Cryptopals.SEAKernelPowerBuffers
