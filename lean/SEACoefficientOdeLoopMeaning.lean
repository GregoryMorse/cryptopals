import SEACoefficientOdeLoopWork
import SEACoefficientRowsMeaning
import SEAElkiesOdeArrayModel

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! Refinement of the actual once-only ODE loop to the formal power-series
array. Both stored arrays are related at every index, including initialized
and future cells. No recurrence invariant is supplied by the caller. -/
namespace Cryptopals.SEACoefficientOdeLoopMeaning

open SEACoefficientOdeLoopWork SEAElkiesOdeArrayModel

attribute [local irreducible] SEACoefficientRowsWork.ode SEACoefficientRowPrograms.compute
attribute [local irreducible] hostRows hostNext run

def Refines (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (count : Nat) (state : Frame) : Prop :=
  (∀ i, (state.unit i : ZMod p)=hostRows (a : ZMod p) (b : ZMod p) count i) ∧
  (∀ i, (state.differential i : ZMod p)=((i : ZMod p)-1)*hostRows (a : ZMod p) (b : ZMod p) count i)

theorem initial_refines (p : Nat) [Fact (Nat.Prime p)] (a b : Int) : Refines p a b 0 initial := by
  constructor <;> intro i <;> by_cases zero : i=0
  all_goals simp [initial,hostRows,zero]

theorem returned_row_unit (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (count : Nat) (state : Frame) (valid : Refines p a b count state)
    (answer : SEAHeightProgram.Environment)
    (returned : (SEACoefficientRowsWork.ode csharp p (count+2) a b state.unit state.differential).value=some answer) :
    (answer 16 : ZMod p)=hostNext (hostRows (a : ZMod p) (b : ZMod p) count)
      (a : ZMod p) (b : ZMod p) (count+2) := by
  rw [SEACoefficientRowsMeaning.ode_source_recurrence csharp p (count+2) a b
    state.unit state.differential answer returned]
  simp_rw [valid.1,valid.2]
  simp only [hostNext,Nat.cast_add,Nat.cast_mul,Nat.cast_ofNat,Nat.cast_one,div_eq_mul_inv,mul_assoc]

theorem write_refines (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (count : Nat)
    (state : Frame) (valid : Refines p a b count state) (answer : SEAHeightProgram.Environment)
    (unit : (answer 16 : ZMod p)=hostNext (hostRows (a : ZMod p) (b : ZMod p) count)
      (a : ZMod p) (b : ZMod p) (count+2))
    (differential : (answer 19 : ZMod p)=(((count+2 : Nat) : ZMod p)-1)*(answer 16 : ZMod p)) :
    Refines p a b (count+1) (write state (count+2) answer) := by
  constructor <;> intro i <;> by_cases here : i=count+2
  · subst i
    simpa only [write,Function.update_self,hostRows] using unit
  · simpa only [write,Function.update_of_ne here,hostRows] using valid.1 i
  · subst i
    simpa only [write,Function.update_self,hostRows,unit] using differential
  · simpa only [write,Function.update_of_ne here,hostRows] using valid.2 i

theorem returned_step_refines (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (count : Nat) (state : Frame) (valid : Refines p a b count state) (answer : Frame)
    (returned : (step csharp p (count+2) a b state).value=some answer) : Refines p a b (count+1) answer := by
  dsimp only [step] at returned
  cases found : (SEACoefficientRowsWork.ode csharp p (count+2) a b state.unit state.differential).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some cells =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    rw [← returned]
    apply write_refines p a b count state valid cells
      (returned_row_unit csharp p a b count state valid cells found)
    simpa only [Nat.cast_add,Nat.cast_ofNat] using
      SEACoefficientRowsMeaning.differential_formula csharp p (count+2) a b state.unit state.differential cells found

theorem returned_run_refines (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (count : Nat) (answer : Frame) (returned : (run csharp p a b count).value=some answer) :
    Refines p a b count answer := by
  induction count generalizing answer with
  | zero =>
    rw [run] at returned
    have same : initial=answer := Option.some.inj returned
    rw [← same]
    exact initial_refines p a b
  | succ count ih =>
    rw [run] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ answer returned
    exact returned_step_refines csharp p a b count before (ih before earlier) answer later

theorem returned_unit_series (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (count : Nat) (answer : Frame) (returned : (run csharp p a b count).value=some answer) (i : Nat) :
    (answer.unit i : ZMod p)=PowerSeries.coeff i
      (SEAElkiesOdeManualSeries.manualSeries (a : ZMod p) (b : ZMod p) (count+1)) := by
  rw [(returned_run_refines csharp p a b count answer returned).1 i,host_rows_refine_manual_series]

theorem returned_differential_series (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (count : Nat) (answer : Frame) (returned : (run csharp p a b count).value=some answer) (i : Nat) :
    (answer.differential i : ZMod p)=((i : ZMod p)-1)*PowerSeries.coeff i
      (SEAElkiesOdeManualSeries.manualSeries (a : ZMod p) (b : ZMod p) (count+1)) := by
  rw [(returned_run_refines csharp p a b count answer returned).2 i,host_rows_refine_manual_series]

end Cryptopals.SEACoefficientOdeLoopMeaning
