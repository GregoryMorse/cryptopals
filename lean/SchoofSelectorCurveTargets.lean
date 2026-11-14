import SchoofClassicalSelectionBridge
import SchoofGeneratedAuxiliaryPrefix
import SchoofOddSelectorSearchBounds

set_option autoImplicit false
set_option Elab.async false

/-! Both source stopping targets, with generated classical and typed odd
prefixes, paid search/control work and actual tested-prime envelopes. The
original native entry/core and small-field joins remain the next R8.4 gate. -/
namespace Cryptopals.SchoofSelectorCurveTargets

open SchoofOddSelectorPublic (curveCutoff)

def target (elementary : Bool) (field : Nat) : Nat := if elementary then field else 2*field.sqrt+2

theorem target_bound (elementary : Bool) (field : Nat) (large : 3 ≤ field) : target elementary field ≤ 4*field := by
  have root := Nat.sqrt_le_self field
  cases elementary <;> simp only [target, Bool.false_eq_true, ite_false, ite_true] <;> omega

theorem both_policies (csharp elementary : Bool) (p : Nat) [Fact (Nat.Prime p)] (valid : 5 ≤ p)
    (room : csharp = true → 4*curveCutoff p ≤ 2147483647) :
    ∃ oddValues oddSteps classicalValues,
      SchoofGeneratedAuxiliaryPrefix.ReadyPrefix (p := p) csharp (target elementary p) (curveCutoff p) oddValues oddSteps ∧
      SchoofClassicalSelectorPublic.Completed csharp p (target elementary p) (curveCutoff p) classicalValues ∧
      SchoofClassicalSelectionBridge.Agreement p (target elementary p) 1 0
        (SchoofClassicalSelectorProgram.compute csharp p (target elementary p)) classicalValues ∧
      (SchoofOddSelectorProgram.compute csharp p (target elementary p)).tested ≤ curveCutoff p-2 := by
  have within := target_bound elementary p (by omega)
  obtain ⟨oddValues, oddSteps, oddComplete⟩ := SchoofGeneratedAuxiliaryPrefix.curve_complete csharp (target elementary p) valid within room
  obtain ⟨classicalValues, classicalComplete⟩ := SchoofClassicalSelectorPublic.curve_complete csharp p (target elementary p)
    (by omega) within (fun host => by have fits := room host; omega)
  have threshold := SchoofPrimeProductBound.threshold p
  have product := SchoofPrimeProductBound.product_wide p (by omega)
  have wide : 2*target elementary p < SchoofPrimeProductFinite.product (curveCutoff p) p := by unfold curveCutoff; omega
  refine ⟨oddValues, oddSteps, classicalValues, oddComplete, classicalComplete,
    SchoofClassicalSelectionBridge.compute_agrees csharp p (target elementary p) (curveCutoff p) classicalValues classicalComplete, ?_⟩
  exact SchoofOddSelectorSearchBounds.compute_tested_bounded csharp p (target elementary p) (curveCutoff p) valid
    (by unfold curveCutoff; omega) wide room
    (fun host => SchoofOddSelectorPublic.curve_fuel_fits p (target elementary p) within (room host))

theorem both_policies_bits (csharp elementary : Bool) (p : Nat) [Fact (Nat.Prime p)] (valid : 5 ≤ p)
    (bits : csharp = true → p.size ≤ 33550335) :
    ∃ oddValues oddSteps classicalValues,
      SchoofGeneratedAuxiliaryPrefix.ReadyPrefix (p := p) csharp (target elementary p) (curveCutoff p) oddValues oddSteps ∧
      SchoofClassicalSelectorPublic.Completed csharp p (target elementary p) (curveCutoff p) classicalValues ∧
      SchoofClassicalSelectionBridge.Agreement p (target elementary p) 1 0
        (SchoofClassicalSelectorProgram.compute csharp p (target elementary p)) classicalValues ∧
      (SchoofOddSelectorProgram.compute csharp p (target elementary p)).tested ≤ curveCutoff p-2 :=
  both_policies csharp elementary p valid (fun host => SchoofPrimeProductBound.int32_search_domain p (bits host))

end Cryptopals.SchoofSelectorCurveTargets
