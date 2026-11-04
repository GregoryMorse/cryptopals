import SEAKernelSeriesPrograms

set_option autoImplicit false
set_option Elab.async false

/-! Exact stored-cell structure of the kernel's logarithm/exponential loops.
Witnesses refer to actual cached integer rows. Initialized and future cells
are retained explicitly, including on the final returned array. -/
namespace Cryptopals.SEAKernelSeriesStructure

open SEAKernelSeriesPrograms

attribute [local irreducible] SEACoefficientRowsWork.logarithm SEACoefficientRowsWork.exponential
attribute [local irreducible] logRows expRows

theorem log_step_witness (csharp : Bool) (p ell degree index : Nat) (source target before after : Cells)
    (returned : (logStep csharp p ell degree index source target before).value=some after) :
    ∃ answer, (SEACoefficientRowsWork.logarithm csharp p ell index source target).value=some answer ∧
      after=Function.update before (index+1) (answer 16) := by
  dsimp only [logStep] at returned
  cases found : (SEACoefficientRowsWork.logarithm csharp p ell index source target).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some answer =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    exact ⟨answer,rfl,returned.symm⟩

theorem exp_step_witness (csharp : Bool) (p degree index : Nat) (logarithm before after : Cells)
    (returned : (expStep csharp p degree index logarithm before).value=some after) :
    ∃ answer, (SEACoefficientRowsWork.exponential csharp p index logarithm before).value=some answer ∧
      after=Function.update before index (answer 8) := by
  dsimp only [expStep] at returned
  cases found : (SEACoefficientRowsWork.exponential csharp p index logarithm before).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some answer =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    exact ⟨answer,rfl,returned.symm⟩

theorem log_step_untouched (csharp : Bool) (p ell degree index : Nat) (source target before after : Cells)
    (returned : (logStep csharp p ell degree index source target before).value=some after)
    (i : Nat) (different : i≠index+1) : after i=before i := by
  obtain ⟨answer,_,rfl⟩ := log_step_witness csharp p ell degree index source target before after returned
  exact Function.update_of_ne different _ _

theorem exp_step_untouched (csharp : Bool) (p degree index : Nat) (logarithm before after : Cells)
    (returned : (expStep csharp p degree index logarithm before).value=some after)
    (i : Nat) (different : i≠index) : after i=before i := by
  obtain ⟨answer,_,rfl⟩ := exp_step_witness csharp p degree index logarithm before after returned
  exact Function.update_of_ne different _ _

theorem log_rows_initial (csharp : Bool) (p ell degree count : Nat) (coordinateSum : Int) (source target after : Cells)
    (returned : (logRows csharp p ell degree coordinateSum source target count).value=some after)
    (i : Nat) (initial : i<2) : after i=logInitial csharp p coordinateSum i := by
  induction count generalizing after with
  | zero =>
    rw [logRows] at returned
    exact congrFun (Option.some.inj returned).symm i
  | succ count ih =>
    rw [logRows] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ after returned
    exact (log_step_untouched csharp p ell degree (count+1) source target before after later i (by omega)).trans
      (ih before earlier)

theorem exp_rows_initial (csharp : Bool) (p degree count : Nat) (logarithm after : Cells)
    (returned : (expRows csharp p degree logarithm count).value=some after) : after 0=1 := by
  induction count generalizing after with
  | zero =>
    rw [expRows] at returned
    have same : expInitial=after := Option.some.inj returned
    rw [← same]
    simp [expInitial]
  | succ count ih =>
    rw [expRows] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ after returned
    exact (exp_step_untouched csharp p degree (count+1) logarithm before after later 0 (by omega)).trans (ih before earlier)

theorem log_rows_future_zero (csharp : Bool) (p ell degree count : Nat) (coordinateSum : Int) (source target after : Cells)
    (returned : (logRows csharp p ell degree coordinateSum source target count).value=some after)
    (i : Nat) (future : count+1 < i) : after i=0 := by
  induction count generalizing after with
  | zero =>
    rw [logRows] at returned
    have same : logInitial csharp p coordinateSum=after := Option.some.inj returned
    rw [← same]
    simp only [logInitial,Function.update_of_ne (by omega : i≠1)]
  | succ count ih =>
    rw [logRows] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ after returned
    exact (log_step_untouched csharp p ell degree (count+1) source target before after later i (by omega)).trans
      (ih before earlier (by omega))

theorem exp_rows_future_zero (csharp : Bool) (p degree count : Nat) (logarithm after : Cells)
    (returned : (expRows csharp p degree logarithm count).value=some after)
    (i : Nat) (future : count < i) : after i=0 := by
  induction count generalizing after with
  | zero =>
    rw [expRows] at returned
    have same : expInitial=after := Option.some.inj returned
    rw [← same]
    simp only [expInitial,ite_eq_right (by omega : i≠0)]
  | succ count ih =>
    rw [expRows] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ after returned
    exact (exp_step_untouched csharp p degree (count+1) logarithm before after later i (by omega)).trans
      (ih before earlier (by omega))

end Cryptopals.SEAKernelSeriesStructure
