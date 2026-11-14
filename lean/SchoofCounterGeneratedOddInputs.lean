import SchoofCounterGeneratedCandidates
import SchoofSelectorPrefixFacts

set_option autoImplicit false
set_option Elab.async false

/-! The original counter's preselected mode receives its actual computed
odd prefix. All prime/unique/width facts and preparation work come from
that computation rather than caller-provided arrays or a successful run. -/
namespace Cryptopals.SchoofCounterGeneratedOddInputs

open SchoofCounterSelectedWork
open SchoofCounterGeneratedCandidates (bound)
open SchoofOddSelectorPublic (curveCutoff)

variable {p height : Nat} [Fact (Nat.Prime p)]

def report (config : Configuration p height) := SchoofOddSelectorProgram.compute config.curve.csharp p (bound config)

def inputs (config : Configuration p height) : List Nat :=
  match (report config).result with
  | .ok values => values
  | .error _ => []

theorem completed (config : Configuration p height)
    (room : config.curve.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    ∃ values, SchoofOddSelectorMeaning.Meaning p (bound config) (curveCutoff p) 2 1
      (SchoofOddSelectorProgram.fuel (bound config)) (SchoofOddSelectorProgram.compute config.curve.csharp p (bound config)) values ∧
      inputs config = values ∧ (report config).work ≤ SchoofOddSelectorWork.budget config.curve.csharp p (bound config) (curveCutoff p) := by
  obtain ⟨values, meaning, cost⟩ := SchoofOddSelectorPublic.curve_complete config.curve.csharp p (bound config)
    (SchoofCounterGeneratedCandidates.large config) (SchoofCounterGeneratedCandidates.target_bound config) room
  refine ⟨values, meaning, ?_, ?_⟩
  · simp only [inputs, report, meaning.returned]
  · simpa only [report, SchoofOddSelectorPublic.curveBudget] using cost

theorem prime (config : Configuration p height)
    (room : config.curve.csharp = true → 4*curveCutoff p ≤ 2147483647) : ∀ q ∈ inputs config, Nat.Prime q := by
  obtain ⟨values, meaning, equal, _⟩ := completed config room
  rw [equal]
  exact fun q member => (SchoofSelectorPrefixFacts.prime_and_distinct p 2 1 values meaning.valid q member).1

theorem characteristic_absent (config : Configuration p height)
    (room : config.curve.csharp = true → 4*curveCutoff p ≤ 2147483647) : p ∉ inputs config := by
  obtain ⟨values, meaning, equal, _⟩ := completed config room
  rw [equal]
  intro member
  exact (SchoofSelectorPrefixFacts.prime_and_distinct p 2 1 values meaning.valid p member).2 rfl

theorem distinct (config : Configuration p height)
    (room : config.curve.csharp = true → 4*curveCutoff p ≤ 2147483647) : (inputs config).Nodup := by
  obtain ⟨values, meaning, equal, _⟩ := completed config room
  rw [equal]
  exact SchoofSelectorPrefixFacts.unique p 2 1 values meaning.valid

theorem wide (config : Configuration p height)
    (room : config.curve.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    2*bound config < ((inputs config).filter (fun q => q ≠ p)).prod := by
  obtain ⟨values, meaning, equal, _⟩ := completed config room
  rw [equal]
  have filtered : values.filter (fun q => q ≠ p) = values := by
    apply List.filter_eq_self.mpr
    intro q member
    simpa only [decide_eq_true_eq] using (SchoofSelectorPrefixFacts.prime_and_distinct p 2 1 values meaning.valid q member).2
  have product := meaning.product
  simp only [Nat.one_mul] at product
  rw [filtered, ← product]
  exact meaning.wide

end Cryptopals.SchoofCounterGeneratedOddInputs
