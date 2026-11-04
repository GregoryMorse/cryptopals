import SEAKernelSeriesStructure
import SEAKernelSeriesUnits

set_option autoImplicit false
set_option Elab.async false

/-! Actual completion/rejection of both kernel-series loops. Every reached
inverse is necessary, independently of its numerator. The bounds are
properties of the requested degree, not of a favorable coefficient trace. -/
namespace Cryptopals.SEAKernelSeriesCompletion

open SEAKernelSeriesPrograms SEAKernelSeriesStructure SEAKernelSeriesUnits

attribute [local irreducible] SEACoefficientRowsWork.logarithm SEACoefficientRowsWork.exponential logRows expRows

theorem log_step_returns (csharp : Bool) (p ell degree index : Nat) [Fact (Nat.Prime p)]
    (source target before : Cells) (unit : (((2*index+1)*(2*index+2) : Nat) : ZMod p)≠0) :
    ∃ after, (logStep csharp p ell degree index source target before).value=some after := by
  obtain ⟨answer,returned⟩ := SEACoefficientScalarCompletion.log_returns csharp p ell index source target unit
  exact ⟨Function.update before (index+1) (answer 16),by simp only [logStep,returned,Option.map_some]⟩

theorem exp_step_returns (csharp : Bool) (p degree index : Nat) [Fact (Nat.Prime p)]
    (logarithm before : Cells) (unit : (index : ZMod p)≠0) :
    ∃ after, (expStep csharp p degree index logarithm before).value=some after := by
  obtain ⟨answer,returned⟩ := SEACoefficientScalarCompletion.exp_returns csharp p index logarithm before unit
  exact ⟨Function.update before index (answer 8),by simp only [expStep,returned,Option.map_some]⟩

theorem log_rows_return_of_units (csharp : Bool) (p ell degree count : Nat) [Fact (Nat.Prime p)]
    (within : count ≤ degree-1) (coordinateSum : Int) (source target : Cells) (units : LogUnits p degree) :
    ∃ after, (logRows csharp p ell degree coordinateSum source target count).value=some after := by
  induction count with
  | zero => exact ⟨logInitial csharp p coordinateSum,by rw [logRows]; rfl⟩
  | succ count ih =>
    obtain ⟨before,earlier⟩ := ih (by omega)
    obtain ⟨after,later⟩ := log_step_returns csharp p ell degree (count+1) source target before
      (units (count+1) (by omega) (by omega))
    exact ⟨after,by rw [logRows,SEAWorkResult.bind_success _ _ before earlier]; exact later⟩

theorem exp_rows_return_of_units (csharp : Bool) (p degree count : Nat) [Fact (Nat.Prime p)]
    (within : count ≤ degree) (logarithm : Cells) (units : ExpUnits p degree) :
    ∃ after, (expRows csharp p degree logarithm count).value=some after := by
  induction count with
  | zero => exact ⟨expInitial,by rw [expRows]; rfl⟩
  | succ count ih =>
    obtain ⟨before,earlier⟩ := ih (by omega)
    obtain ⟨after,later⟩ := exp_step_returns csharp p degree (count+1) logarithm before (units (count+1) (by omega) (by omega))
    exact ⟨after,by rw [expRows,SEAWorkResult.bind_success _ _ before earlier]; exact later⟩

theorem log_rows_require_reached_units (csharp : Bool) (p ell degree count : Nat) [Fact (Nat.Prime p)]
    (coordinateSum : Int) (source target after : Cells)
    (returned : (logRows csharp p ell degree coordinateSum source target count).value=some after) :
    ∀ k, 1 ≤ k → k ≤ count → (((2*k+1)*(2*k+2) : Nat) : ZMod p)≠0 := by
  induction count generalizing after with
  | zero => intro k positive within; omega
  | succ count ih =>
    rw [logRows] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ after returned
    obtain ⟨answer,found,_⟩ := log_step_witness csharp p ell degree (count+1) source target before after later
    intro k positive within
    by_cases last : k=count+1
    · subst k; exact log_returned_unit csharp p ell (count+1) source target answer found
    · exact ih before earlier k positive (by omega)

theorem exp_rows_require_reached_units (csharp : Bool) (p degree count : Nat) [Fact (Nat.Prime p)]
    (logarithm after : Cells) (returned : (expRows csharp p degree logarithm count).value=some after) :
    ∀ k, 1 ≤ k → k ≤ count → (k : ZMod p)≠0 := by
  induction count generalizing after with
  | zero => intro k positive within; omega
  | succ count ih =>
    rw [expRows] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ after returned
    obtain ⟨answer,found,_⟩ := exp_step_witness csharp p degree (count+1) logarithm before after later
    intro k positive within
    by_cases last : k=count+1
    · subst k; exact exp_returned_unit csharp p (count+1) logarithm before answer found
    · exact ih before earlier k positive (by omega)

theorem logarithm_return_iff_characteristic (csharp : Bool) (p ell degree : Nat) [Fact (Nat.Prime p)]
    (large : 2<p) (coordinateSum : Int) (source target : Cells) :
    (∃ after, (logarithm csharp p ell degree coordinateSum source target).value=some after) ↔ 2*degree<p := by
  constructor
  · rintro ⟨after,returned⟩
    apply log_units_force_characteristic p degree large
    intro k positive within
    exact log_rows_require_reached_units csharp p ell degree (degree-1) coordinateSum source target after returned k positive (by omega)
  · intro bound
    exact log_rows_return_of_units csharp p ell degree (degree-1) (Nat.le_refl _) coordinateSum source target
      (log_units_of_characteristic p degree bound)

theorem exponential_return_iff_characteristic (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)]
    (logarithm : Cells) : (∃ after, (exponential csharp p degree logarithm).value=some after) ↔ degree<p := by
  constructor
  · rintro ⟨after,returned⟩
    exact exp_units_force_characteristic p degree (Fact.out : Nat.Prime p).pos
      (exp_rows_require_reached_units csharp p degree degree logarithm after returned)
  · intro bound
    exact exp_rows_return_of_units csharp p degree degree (Nat.le_refl _) logarithm (exp_units_of_characteristic p degree bound)

theorem logarithm_crossed_rejects (csharp : Bool) (p ell degree : Nat) [Fact (Nat.Prime p)]
    (large : 2<p) (coordinateSum : Int) (source target : Cells) (crossed : p ≤ 2*degree) :
    (logarithm csharp p ell degree coordinateSum source target).value=none := by
  cases found : (logarithm csharp p ell degree coordinateSum source target).value with
  | none => rfl
  | some after =>
    have bound := (logarithm_return_iff_characteristic csharp p ell degree large coordinateSum source target).mp ⟨after,found⟩
    omega

theorem exponential_crossed_rejects (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)]
    (logarithm : Cells) (crossed : p ≤ degree) : (exponential csharp p degree logarithm).value=none := by
  cases found : (exponential csharp p degree logarithm).value with
  | none => rfl
  | some after =>
    have bound := (exponential_return_iff_characteristic csharp p degree logarithm).mp ⟨after,found⟩
    omega

end Cryptopals.SEAKernelSeriesCompletion
