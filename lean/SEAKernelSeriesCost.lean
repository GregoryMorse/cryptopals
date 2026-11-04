import SEAKernelSeriesPrograms

set_option autoImplicit false
set_option Elab.async false

/-! Complete logarithm and exponential loop budgets. Canonical cells are
derived from the actual rows, rather than supplied as a measured-height
transcript. The bounds include rejected rows and skipped failed prefixes. -/
namespace Cryptopals.SEAKernelSeriesCost

open SEAKernelSeriesPrograms

attribute [local irreducible] SEACoefficientRowsWork.logarithm SEACoefficientRowsWork.exponential
attribute [local irreducible] SEACoefficientRowsWork.logBudget SEACoefficientRowsWork.expBudget
attribute [local irreducible] counterBudget logPrepareBudget expPrepareBudget

theorem log_prepare_bounded (csharp : Bool) (p inputBits degree : Nat) (positive : 0<p)
    (coordinateSum : Int) (fits : coordinateSum.natAbs.size ≤ inputBits) :
    SEAWorkResult.Bounded (Canonical p) (logPrepareBudget p inputBits degree) (logPrepare csharp p degree coordinateSum) := by
  refine ⟨log_prepare_cost csharp p inputBits degree positive coordinateSum fits,?_⟩
  intro after returned
  have same : logInitial csharp p coordinateSum=after := Option.some.inj returned
  rw [← same]
  exact log_initial_canonical csharp p positive coordinateSum

theorem log_step_bounded (csharp : Bool) (p ell degree index : Nat) (positive : 0<p)
    (hd : degree ≤ ell) (hi : index ≤ ell) (source target before : Cells)
    (hs : Canonical p source) (ht : Canonical p target) (valid : Canonical p before) :
    SEAWorkResult.Bounded (Canonical p) (SEACoefficientRowsWork.logBudget p 0 ell+2*counterBudget ell+6)
      (logStep csharp p ell degree index source target before) := by
  have row := SEACoefficientRowsWork.log_complete_cost csharp p 0 ell ell index positive (Nat.le_refl _) hi source target
    (SEACoefficientDirectLoopWork.canonical_within p source hs) (SEACoefficientDirectLoopWork.canonical_within p target ht)
  have controls := control_cost ell degree index hd hi
  refine ⟨?_,?_⟩
  · change (SEACoefficientRowsWork.logarithm csharp p ell index source target).work+control degree index ≤ _
    omega
  intro after returned
  dsimp only [logStep] at returned
  cases found : (SEACoefficientRowsWork.logarithm csharp p ell index source target).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some answer =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    rw [← returned]
    exact SEACoefficientDirectLoopWork.update_canonical p before valid (index+1) _
      (SEACoefficientOutputRanges.log_canonical csharp p ell index positive source target answer found)

theorem log_rows_bounded (csharp : Bool) (p inputBits ell degree count : Nat) (positive : 0<p)
    (hd : degree ≤ ell) (within : count ≤ degree-1) (coordinateSum : Int)
    (fits : coordinateSum.natAbs.size ≤ inputBits) (source target : Cells)
    (hs : Canonical p source) (ht : Canonical p target) :
    SEAWorkResult.Bounded (Canonical p) (logBudget p inputBits ell degree count)
      (logRows csharp p ell degree coordinateSum source target count) := by
  induction count with
  | zero => simpa only [logRows,logBudget,Nat.zero_mul,Nat.add_zero] using
      log_prepare_bounded csharp p inputBits degree positive coordinateSum fits
  | succ count ih =>
    have before := ih (by omega)
    have composed := SEAWorkResult.bind_bounded (Canonical p) (Canonical p)
      (logBudget p inputBits ell degree count) (SEACoefficientRowsWork.logBudget p 0 ell+2*counterBudget ell+6)
      (logRows csharp p ell degree coordinateSum source target count)
      (logStep csharp p ell degree (count+1) source target) before
      (fun cells valid => log_step_bounded csharp p ell degree (count+1) positive hd (by omega) source target cells hs ht valid)
    apply SEAWorkResult.bounded_mono _ _ _ _ composed
    simp only [logBudget,Nat.add_mul,Nat.one_mul]
    omega

theorem logarithm_complete_bounded (csharp : Bool) (p inputBits ell degree : Nat) (positive : 0<p)
    (hd : degree ≤ ell) (coordinateSum : Int) (fits : coordinateSum.natAbs.size ≤ inputBits)
    (source target : Cells) (hs : Canonical p source) (ht : Canonical p target) :
    SEAWorkResult.Bounded (Canonical p) (logBudget p inputBits ell degree (degree-1))
      (logarithm csharp p ell degree coordinateSum source target) :=
  log_rows_bounded csharp p inputBits ell degree (degree-1) positive hd (Nat.le_refl _) coordinateSum fits source target hs ht

theorem logarithm_complete_cost (csharp : Bool) (p inputBits ell degree : Nat) (positive : 0<p)
    (hd : degree ≤ ell) (coordinateSum : Int) (fits : coordinateSum.natAbs.size ≤ inputBits)
    (source target : Cells) (hs : Canonical p source) (ht : Canonical p target) :
    (logarithm csharp p ell degree coordinateSum source target).work ≤ logBudget p inputBits ell degree (degree-1) :=
  (logarithm_complete_bounded csharp p inputBits ell degree positive hd coordinateSum fits source target hs ht).1

theorem exp_prepare_bounded (csharp : Bool) (p degree : Nat) (large : 1<p) :
    SEAWorkResult.Bounded (Canonical p) (expPrepareBudget degree) (expPrepare csharp degree) := by
  refine ⟨exp_prepare_cost csharp degree,?_⟩
  intro after returned
  have same : expInitial=after := Option.some.inj returned
  rw [← same]
  exact exp_initial_canonical p large

theorem exp_step_bounded (csharp : Bool) (p degree index : Nat) (positive : 0<p) (hi : index ≤ degree)
    (logarithm before : Cells) (hl : Canonical p logarithm) (valid : Canonical p before) :
    SEAWorkResult.Bounded (Canonical p) (SEACoefficientRowsWork.expBudget p 0 degree+2*counterBudget degree+6)
      (expStep csharp p degree index logarithm before) := by
  have row := SEACoefficientRowsWork.exp_complete_cost csharp p 0 degree index positive hi logarithm before
    (SEACoefficientDirectLoopWork.canonical_within p logarithm hl) (SEACoefficientDirectLoopWork.canonical_within p before valid)
  have controls := control_cost degree degree index (Nat.le_refl _) hi
  refine ⟨?_,?_⟩
  · change (SEACoefficientRowsWork.exponential csharp p index logarithm before).work+control degree index ≤ _
    omega
  intro after returned
  dsimp only [expStep] at returned
  cases found : (SEACoefficientRowsWork.exponential csharp p index logarithm before).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some answer =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    rw [← returned]
    exact SEACoefficientDirectLoopWork.update_canonical p before valid index _
      (SEACoefficientOutputRanges.exp_canonical csharp p index positive logarithm before answer found)

theorem exp_rows_bounded (csharp : Bool) (p degree count : Nat) (large : 1<p) (within : count ≤ degree)
    (logarithm : Cells) (hl : Canonical p logarithm) :
    SEAWorkResult.Bounded (Canonical p) (expBudget p degree count) (expRows csharp p degree logarithm count) := by
  induction count with
  | zero => simpa only [expRows,expBudget,Nat.zero_mul,Nat.add_zero] using exp_prepare_bounded csharp p degree large
  | succ count ih =>
    have before := ih (by omega)
    have composed := SEAWorkResult.bind_bounded (Canonical p) (Canonical p) (expBudget p degree count)
      (SEACoefficientRowsWork.expBudget p 0 degree+2*counterBudget degree+6)
      (expRows csharp p degree logarithm count) (expStep csharp p degree (count+1) logarithm) before
      (fun cells valid => exp_step_bounded csharp p degree (count+1) (by omega) (by omega) logarithm cells hl valid)
    apply SEAWorkResult.bounded_mono _ _ _ _ composed
    simp only [expBudget,Nat.add_mul,Nat.one_mul]
    omega

theorem exponential_complete_bounded (csharp : Bool) (p degree : Nat) (large : 1<p)
    (logarithm : Cells) (hl : Canonical p logarithm) :
    SEAWorkResult.Bounded (Canonical p) (expBudget p degree degree) (exponential csharp p degree logarithm) :=
  exp_rows_bounded csharp p degree degree large (Nat.le_refl _) logarithm hl

theorem exponential_complete_cost (csharp : Bool) (p degree : Nat) (large : 1<p)
    (logarithm : Cells) (hl : Canonical p logarithm) :
    (exponential csharp p degree logarithm).work ≤ expBudget p degree degree :=
  (exponential_complete_bounded csharp p degree large logarithm hl).1

end Cryptopals.SEAKernelSeriesCost
