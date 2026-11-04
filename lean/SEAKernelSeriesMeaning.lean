import SEAKernelSeriesStructure
import SEAElkiesKernelSeriesExtraction

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! The actual integer arrays refine the logarithm and exponential streams.
The loop invariant is derived here, including initialized/future cells.
Prefix congruence permits later composition with the genuine Weierstrass
coefficients without treating uncomputed tail cells as mathematical data. -/
namespace Cryptopals.SEAKernelSeriesMeaning

open SEAKernelSeriesPrograms SEAKernelSeriesStructure SEAElkiesKernelSeriesExtraction

attribute [local irreducible] SEACoefficientRowsWork.logarithm SEACoefficientRowsWork.exponential logRows expRows

def LogRefines (p ell : Nat) [Fact (Nat.Prime p)] (coordinateSum : Int) (source target : Cells)
    (count : Nat) (cells : Cells) : Prop :=
  ∀ i, (cells i : ZMod p)=if i ≤ count+1 then
    elkiesLogarithm ell (coordinateSum : ZMod p) (fun k => (source k : ZMod p)) (fun k => (target k : ZMod p)) i else 0

def ExpRefines (p : Nat) [Fact (Nat.Prime p)] (logarithm : Cells) (count : Nat) (cells : Cells) : Prop :=
  ∀ i, (cells i : ZMod p)=if i ≤ count then expStream (fun k => (logarithm k : ZMod p)) i else 0

theorem log_initial_refines (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (coordinateSum : Int) (source target : Cells) :
    LogRefines p ell coordinateSum source target 0 (logInitial csharp p coordinateSum) := by
  intro i
  cases i with
  | zero => simp [logInitial,elkiesLogarithm]
  | succ i =>
    cases i with
    | zero =>
      change (SEAFieldScalarWork.normalize csharp p (-coordinateSum) : ZMod p)=-(coordinateSum : ZMod p)
      rw [SEAFieldScalarWork.normalize_field csharp p (Fact.out : Nat.Prime p).pos]
      simp
    | succ i =>
      simp only [logInitial,Function.update_of_ne (by omega : i+1+1≠1),Int.cast_zero,
        ite_eq_right (by omega : ¬i+1+1 ≤ 0+1)]

theorem log_row_field (csharp : Bool) (p ell count : Nat) [Fact (Nat.Prime p)] (coordinateSum : Int)
    (source target : Cells) (answer : SEAHeightProgram.Environment)
    (returned : (SEACoefficientRowsWork.logarithm csharp p ell (count+1) source target).value=some answer) :
    (answer 16 : ZMod p)=elkiesLogarithm ell (coordinateSum : ZMod p)
      (fun k => (source k : ZMod p)) (fun k => (target k : ZMod p)) (count+2) := by
  simpa only [elkiesLogarithm,Nat.cast_mul,Nat.cast_add,Nat.cast_ofNat,Nat.cast_one] using
    SEACoefficientRowsMeaning.log_formula csharp p ell (count+1) source target answer returned

theorem log_rows_refine (csharp : Bool) (p ell degree count : Nat) [Fact (Nat.Prime p)]
    (coordinateSum : Int) (source target after : Cells)
    (returned : (logRows csharp p ell degree coordinateSum source target count).value=some after) :
    LogRefines p ell coordinateSum source target count after := by
  induction count generalizing after with
  | zero =>
    rw [logRows] at returned
    have same : logInitial csharp p coordinateSum=after := Option.some.inj returned
    rw [← same]
    exact log_initial_refines csharp p ell coordinateSum source target
  | succ count ih =>
    rw [logRows] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ after returned
    have previous := ih before earlier
    obtain ⟨answer,found,rfl⟩ := log_step_witness csharp p ell degree (count+1) source target before after later
    intro i
    by_cases here : i=count+1+1
    · subst i
      rw [Function.update_self,ite_eq_left (by omega : count+1+1 ≤ count+1+1)]
      exact log_row_field csharp p ell count coordinateSum source target answer found
    · rw [Function.update_of_ne here,previous i]
      by_cases within : i ≤ count+1
      · rw [ite_eq_left within,ite_eq_left (by omega : i ≤ count+1+1)]
      · rw [ite_eq_right within,ite_eq_right (by omega : ¬i ≤ count+1+1)]

theorem logarithm_returned_coefficient (csharp : Bool) (p ell degree : Nat) [Fact (Nat.Prime p)]
    (positive : 1 ≤ degree) (coordinateSum : Int) (source target after : Cells)
    (returned : (logarithm csharp p ell degree coordinateSum source target).value=some after)
    (i : Nat) (within : i ≤ degree) :
    (after i : ZMod p)=elkiesLogarithm ell (coordinateSum : ZMod p)
      (fun k => (source k : ZMod p)) (fun k => (target k : ZMod p)) i := by
  have full := log_rows_refine csharp p ell degree (degree-1) coordinateSum source target after returned i
  rwa [ite_eq_left (by omega : i ≤ degree-1+1)] at full

theorem exp_initial_refines (p : Nat) [Fact (Nat.Prime p)] (logarithm : Cells) :
    ExpRefines p logarithm 0 expInitial := by
  intro i
  cases i with
  | zero => simp [expInitial,exp_stream_constant]
  | succ i => simp [expInitial]

theorem exp_row_field (csharp : Bool) (p count : Nat) [Fact (Nat.Prime p)] (logarithm before : Cells)
    (valid : ExpRefines p logarithm count before) (answer : SEAHeightProgram.Environment)
    (returned : (SEACoefficientRowsWork.exponential csharp p (count+1) logarithm before).value=some answer) :
    (answer 8 : ZMod p)=expStream (fun k => (logarithm k : ZMod p)) (count+1) := by
  rw [SEACoefficientRowsMeaning.exp_source_recurrence csharp p (count+1) logarithm before answer returned,
    exp_stream_source_recurrence]
  simp only [Nat.add_sub_cancel]
  congr 1
  apply Finset.sum_congr rfl
  intro i _
  rw [valid (count-i),ite_eq_left (Nat.sub_le count i)]

theorem exp_rows_refine (csharp : Bool) (p degree count : Nat) [Fact (Nat.Prime p)] (logarithm after : Cells)
    (returned : (expRows csharp p degree logarithm count).value=some after) :
    ExpRefines p logarithm count after := by
  induction count generalizing after with
  | zero =>
    rw [expRows] at returned
    have same : expInitial=after := Option.some.inj returned
    rw [← same]
    exact exp_initial_refines p logarithm
  | succ count ih =>
    rw [expRows] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ after returned
    have previous := ih before earlier
    obtain ⟨answer,found,rfl⟩ := exp_step_witness csharp p degree (count+1) logarithm before after later
    intro i
    by_cases here : i=count+1
    · subst i
      rw [Function.update_self,ite_eq_left (Nat.le_refl _)]
      exact exp_row_field csharp p count logarithm before previous answer found
    · rw [Function.update_of_ne here,previous i]
      by_cases within : i ≤ count
      · rw [ite_eq_left within,ite_eq_left (by omega : i ≤ count+1)]
      · rw [ite_eq_right within,ite_eq_right (by omega : ¬i ≤ count+1)]

theorem exponential_returned_coefficient (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)]
    (logarithm after : Cells) (returned : (exponential csharp p degree logarithm).value=some after)
    (i : Nat) (within : i ≤ degree) :
    (after i : ZMod p)=expStream (fun k => (logarithm k : ZMod p)) i := by
  have full := exp_rows_refine csharp p degree degree logarithm after returned i
  rwa [ite_eq_left within] at full

theorem logarithm_prefix_congr (p ell degree : Nat) [Fact (Nat.Prime p)] (coordinateSum : ZMod p)
    (source target otherSource otherTarget : Nat → ZMod p)
    (hs : ∀ k, k < degree → source k=otherSource k) (ht : ∀ k, k < degree → target k=otherTarget k)
    (i : Nat) (within : i ≤ degree) :
    elkiesLogarithm ell coordinateSum source target i=elkiesLogarithm ell coordinateSum otherSource otherTarget i := by
  cases i with
  | zero => rfl
  | succ i =>
    cases i with
    | zero => rfl
    | succ i => simp only [elkiesLogarithm,hs (i+1) (by omega),ht (i+1) (by omega)]

theorem exponential_prefix_congr (p degree : Nat) [Fact (Nat.Prime p)] (first second : Nat → ZMod p)
    (same : ∀ i, i ≤ degree → first i=second i) :
    ∀ i, i ≤ degree → expStream first i=expStream second i := by
  apply exp_stream_unique_prefix second (expStream first) degree
  · exact exp_stream_constant first
  · intro n within
    rw [exp_stream_source_recurrence]
    congr 1
    apply Finset.sum_congr rfl
    intro i membership
    have index := Finset.mem_range.mp membership
    rw [same (i+1) (by omega)]

end Cryptopals.SEAKernelSeriesMeaning
