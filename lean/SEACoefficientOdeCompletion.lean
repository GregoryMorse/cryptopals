import SEACoefficientScalarCompletion
import SEACoefficientOdeStructure
import SEACoefficientDenominators

set_option autoImplicit false
set_option Elab.async false

/-! Necessary and sufficient completion condition of the actual finite ODE
loop. Every required inverse is derived from the original precision. A
crossed characteristic boundary rejects even a vanishing numerator. -/
namespace Cryptopals.SEACoefficientOdeCompletion

open SEACoefficientOdeLoopWork SEACoefficientDenominators

attribute [local irreducible] run SEACoefficientRowsWork.ode

theorem step_returns (csharp : Bool) (p n : Nat) [Fact (Nat.Prime p)] (a b : Int) (before : Frame)
    (unit : ((2*n+1 : Nat) : ZMod p)≠0) : ∃ answer, (step csharp p n a b before).value=some answer := by
  obtain ⟨cells,returned⟩ := SEACoefficientScalarCompletion.ode_returns csharp p n a b before.unit before.differential unit
  refine ⟨write before n cells,?_⟩
  simp only [step,returned,Option.map_some]

theorem run_returns_of_units (csharp : Bool) (p precision count : Nat) [Fact (Nat.Prime p)]
    (fits : count ≤ precision) (a b : Int) (units : OdeUnits p precision) :
    ∃ answer, (run csharp p a b count).value=some answer := by
  induction count with
  | zero => exact ⟨initial,by rw [run]; rfl⟩
  | succ count ih =>
    obtain ⟨before,earlier⟩ := ih (show count ≤ precision by omega)
    obtain ⟨answer,later⟩ := step_returns csharp p (count+2) a b before (units (count+2) (by omega) (by omega))
    refine ⟨answer,?_⟩
    rw [run,SEAWorkResult.bind_success _ _ before earlier]
    exact later

theorem run_requires_units (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (count : Nat)
    (answer : Frame) (returned : (run csharp p a b count).value=some answer) : OdeUnits p count := by
  induction count generalizing answer with
  | zero => intro n positive within; omega
  | succ count ih =>
    rw [run] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ answer returned
    intro n positive within
    by_cases last : n=count+2
    · subst n
      obtain ⟨cells,found,_⟩ := SEACoefficientOdeStructure.returned_step_witness csharp p (count+2) a b before answer later
      exact SEACoefficientScalarCompletion.ode_returned_unit csharp p (count+2) a b before.unit before.differential cells found
    · exact ih before earlier n positive (by omega)

theorem run_return_iff_characteristic (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)]
    (large : 3<p) (a b : Int) :
    (∃ answer, (run csharp p a b precision).value=some answer) ↔ 2*precision+3<p := by
  constructor
  · rintro ⟨answer,returned⟩
    exact ode_units_force_characteristic p precision Fact.out large (run_requires_units csharp p a b precision answer returned)
  · intro bound
    exact run_returns_of_units csharp p precision precision (Nat.le_refl _) a b (ode_units_of_characteristic p precision bound)

theorem run_returns (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (bound : 2*precision+3<p) : ∃ answer, (run csharp p a b precision).value=some answer :=
  run_returns_of_units csharp p precision precision (Nat.le_refl _) a b (ode_units_of_characteristic p precision bound)

theorem crossed_characteristic_rejects (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)]
    (large : 3<p) (a b : Int) (crossed : p ≤ 2*precision+3) : (run csharp p a b precision).value=none := by
  cases found : (run csharp p a b precision).value with
  | none => rfl
  | some answer =>
    have bound := (run_return_iff_characteristic csharp p precision large a b).mp ⟨answer,found⟩
    omega

end Cryptopals.SEACoefficientOdeCompletion
