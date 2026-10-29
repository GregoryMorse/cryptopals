import SEACoefficientDirectStructure
import SEACoefficientScalarCompletion
import SEACoefficientDenominators

set_option autoImplicit false
set_option Elab.async false

/-! Completion of the complete direct coefficient route, including both
conditional seeds. Necessity counts every inverse actually reached, so a
zero numerator cannot conceal a crossed characteristic boundary. -/
namespace Cryptopals.SEACoefficientDirectCompletion

open SEACoefficientDirectLoopWork SEACoefficientDirectStructure SEACoefficientDenominators

attribute [local irreducible] rows SEACoefficientRowsWork.seed SEACoefficientRowsWork.direct

theorem seed_step_returns (csharp : Bool) (p index denominator : Nat) [Fact (Nat.Prime p)]
    (parameter : Int) (before : Cells) (unit : (denominator : ZMod p)≠0) :
    ∃ after, (seedStep csharp p index denominator parameter before).value=some after := by
  obtain ⟨answer,returned⟩ := SEACoefficientScalarCompletion.seed_returns csharp p denominator parameter unit
  exact ⟨Function.update before index (answer 10),by simp only [seedStep,returned,Option.map_some]⟩

theorem guarded_seed_returns (csharp : Bool) (p precision index denominator : Nat) [Fact (Nat.Prime p)]
    (parameter : Int) (before : Cells) (unit : index ≤ precision → (denominator : ZMod p)≠0) :
    ∃ after, (guardedSeed csharp p precision index denominator parameter before).value=some after := by
  by_cases entered : index ≤ precision
  · obtain ⟨after,returned⟩ := seed_step_returns csharp p index denominator parameter before (unit entered)
    exact ⟨after,by simpa only [guardedSeed,ite_eq_left entered] using returned⟩
  · exact ⟨before,by simp only [guardedSeed,ite_eq_right entered]⟩

theorem prepare_returns (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (units : DirectUnits p precision) : ∃ after, (prepare csharp p precision a b).value=some after := by
  obtain ⟨before,earlier⟩ := guarded_seed_returns csharp p precision 1 5 a initial units.1
  obtain ⟨after,later⟩ := guarded_seed_returns csharp p precision 2 7 b before units.2.1
  exact ⟨after,by rw [prepare,SEAWorkResult.bind_success _ _ before earlier]; exact later⟩

theorem step_returns (csharp : Bool) (p index : Nat) [Fact (Nat.Prime p)] (large : 3 ≤ index)
    (before : Cells) (unit : (((index-2)*(2*index+3) : Nat) : ZMod p)≠0) :
    ∃ after, (step csharp p index before).value=some after := by
  obtain ⟨answer,returned⟩ := SEACoefficientScalarCompletion.direct_returns csharp p index large before unit
  exact ⟨Function.update before index (answer 16),by simp only [step,returned,Option.map_some]⟩

theorem rows_returns_of_units (csharp : Bool) (p precision count : Nat) [Fact (Nat.Prime p)] (fits : count ≤ precision-2)
    (a b : Int) (units : DirectUnits p precision) : ∃ after, (rows csharp p precision a b count).value=some after := by
  induction count with
  | zero => rw [rows]; exact prepare_returns csharp p precision a b units
  | succ count ih =>
    obtain ⟨before,earlier⟩ := ih (show count ≤ precision-2 by omega)
    obtain ⟨after,later⟩ := step_returns csharp p (count+3) (by omega) before (units.2.2 (count+3) (by omega) (by omega))
    exact ⟨after,by rw [rows,SEAWorkResult.bind_success _ _ before earlier]; exact later⟩

theorem prepare_requires_seeds (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (after : Cells) (returned : (prepare csharp p precision a b).value=some after) :
    (1 ≤ precision → (5 : ZMod p)≠0) ∧ (2 ≤ precision → (7 : ZMod p)≠0) := by
  obtain ⟨before,first,second⟩ := prepare_witness csharp p precision a b after returned
  constructor
  · intro entered
    obtain ⟨answer,found,_⟩ := returned_seed_witness csharp p 1 5 a initial before
      (guarded_seed_entered csharp p precision 1 5 a initial before entered first)
    exact SEACoefficientScalarCompletion.seed_returned_unit csharp p 5 a answer found
  · intro entered
    obtain ⟨answer,found,_⟩ := returned_seed_witness csharp p 2 7 b before after
      (guarded_seed_entered csharp p precision 2 7 b before after entered second)
    exact SEACoefficientScalarCompletion.seed_returned_unit csharp p 7 b answer found

theorem rows_requires_reached_units (csharp : Bool) (p precision count : Nat) [Fact (Nat.Prime p)]
    (fits : count ≤ precision-2) (a b : Int) (after : Cells)
    (returned : (rows csharp p precision a b count).value=some after) :
    (1 ≤ precision → (5 : ZMod p)≠0) ∧ (2 ≤ precision → (7 : ZMod p)≠0) ∧
      ∀ k, 3 ≤ k → k ≤ count+2 → (((k-2)*(2*k+3) : Nat) : ZMod p)≠0 := by
  induction count generalizing after with
  | zero =>
    rw [rows] at returned
    have seeds := prepare_requires_seeds csharp p precision a b after returned
    exact ⟨seeds.1,seeds.2,by intro k positive within; omega⟩
  | succ count ih =>
    rw [rows] at returned
    obtain ⟨before,earlier,later⟩ := SEAWorkResult.returned_bind _ _ after returned
    have previous := ih (by omega) before earlier
    obtain ⟨answer,found,_⟩ := returned_step_witness csharp p (count+3) before after later
    refine ⟨previous.1,previous.2.1,?_⟩
    intro k positive within
    by_cases last : k=count+3
    · subst k
      exact SEACoefficientScalarCompletion.direct_returned_unit csharp p (count+3) (by omega) before answer found
    · exact previous.2.2 k positive (by omega)

theorem compute_return_iff_characteristic (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)]
    (large : 3<p) (a b : Int) :
    (∃ after, (compute csharp p precision a b).value=some after) ↔ 2*precision+3<p := by
  constructor
  · rintro ⟨after,returned⟩
    have reached := rows_requires_reached_units csharp p precision (precision-2) (Nat.le_refl _) a b after returned
    have units : DirectUnits p precision := ⟨reached.1,reached.2.1,fun k positive within => reached.2.2 k positive (by omega)⟩
    exact direct_units_force_characteristic p precision Fact.out large units
  · intro bound
    obtain ⟨after,returned⟩ := rows_returns_of_units csharp p precision (precision-2) (Nat.le_refl _) a b
      (direct_units_of_characteristic p precision bound)
    exact ⟨after,returned⟩

theorem compute_returns (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (bound : 2*precision+3<p) : ∃ after, (compute csharp p precision a b).value=some after := by
  obtain ⟨after,returned⟩ := rows_returns_of_units csharp p precision (precision-2) (Nat.le_refl _) a b
    (direct_units_of_characteristic p precision bound)
  exact ⟨after,returned⟩

theorem crossed_characteristic_rejects (csharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)]
    (large : 3<p) (a b : Int) (crossed : p ≤ 2*precision+3) : (compute csharp p precision a b).value=none := by
  cases found : (compute csharp p precision a b).value with
  | none => rfl
  | some after =>
    have bound := (compute_return_iff_characteristic csharp p precision large a b).mp ⟨after,found⟩
    omega

end Cryptopals.SEACoefficientDirectCompletion
