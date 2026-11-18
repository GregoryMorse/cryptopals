import SchoofCompactSelectorCompletion
import SEAControllerGeneratedEntry
import CurveGeneratorLayoutBounds
import CurveGeneratorNativeInputs

set_option autoImplicit false
set_option Elab.async false

/-! Compact cutoff for the exact generated SEA prefix and the layout of each
selected eta/Newton generator. The report and typed conversion are the
existing computations. -/
namespace Cryptopals.SEACompactGeneratedAuxiliary

open SchoofCompactPrimeBound (cutoff)
open SchoofCompactSelectorCompletion (allocation allocation_supported selector_fuel_fits target_wide)
open SEAObservationStepContext (Configuration)

theorem allocation_room (field verification : Nat)
    (allocated : allocation field verification ≤ 2147483647) :
    4 * cutoff field ≤ 2147483647 ∧
      CurveGeneratorLayoutBounds.expandedCap (cutoff field) verification ≤ 2147483647 := by
  change 4 * cutoff field * (cutoff field + verification + 2) ≤ 2147483647 at allocated
  have positive : 1 ≤ cutoff field + verification + 2 := by omega
  have fitted := (Nat.mul_le_mul_left (4 * cutoff field) positive).trans allocated
  rw [Nat.mul_one] at fitted
  refine ⟨fitted, ?_⟩
  change cutoff field * (cutoff field + verification + 2) ≤ 2147483647
  rw [Nat.mul_assoc] at allocated
  omega

variable {p : Nat} [Fact (Nat.Prime p)]

theorem typed_complete (csharp : Bool) (target : Nat) (valid : 5 ≤ p) (within : target ≤ 4 * p)
    (room : csharp = true → 4 * cutoff p ≤ 2147483647) :
    ∃ values steps, SchoofGeneratedAuxiliaryPrefix.ReadyPrefix (p := p) csharp target (cutoff p) values steps := by
  have large : 2 ≤ cutoff p := (by decide : 2 ≤ 1024).trans (Nat.le_max_left _ _)
  have wide := target_wide p p target (by omega) le_rfl within
  have fuelRoom : csharp = true → SchoofOddSelectorProgram.fuel target ≤ 2147483647 := fun host => by
    have fit := room host
    have fuel := selector_fuel_fits p target within
    omega
  exact SchoofGeneratedAuxiliaryPrefix.complete csharp target (cutoff p) valid large wide room fuelRoom

theorem selected_ready (config : Configuration p)
    (room : config.csharp = true → 4 * cutoff p ≤ 2147483647) :
    ∃ values steps, SchoofGeneratedAuxiliaryPrefix.ReadyPrefix config.csharp
      (SEAControllerGeneratedEntry.target config) (cutoff p) values steps ∧
      SEAControllerGeneratedEntry.selected config = steps := by
  have valid := (SEAObservationCurveEntry.accepted_iff config.csharp p config.a config.b).mp config.accepted
  obtain ⟨values, steps, ready⟩ := typed_complete config.csharp (SEAControllerGeneratedEntry.target config)
    valid.1 (SEAControllerGeneratedEntry.target_bound config) room
  exact ⟨values, steps, ready, by simp only [SEAControllerGeneratedEntry.selected,
    SEAControllerGeneratedEntry.rawSelector, ready.raw.returned, ready.converted, Option.getD_some]⟩

theorem selected_bound (config : Configuration p)
    (room : config.csharp = true → 4 * cutoff p ≤ 2147483647) :
    ∀ step ∈ SEAControllerGeneratedEntry.selected config, step.ell ≤ cutoff p := by
  obtain ⟨_, steps, ready, selected⟩ := selected_ready config room
  rw [selected]
  exact ready.bounded

private theorem step_three (step : SchoofPrimeResidue.Auxiliary p) : 3 ≤ step.ell := by
  have positive := step.positive
  change 3 ≤ 2 * step.m + 1
  omega

theorem generator_work (config : Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config)
    (room : config.csharp = true → 4 * cutoff p ≤ 2147483647) :
    (SEAElkiesRelationWork.compute config.csharp p step.ell config.integerRelation config.verification
      config.route).work ≤ CurveGeneratorOriginalBounds.generatorPrice p (cutoff p) config.verification := by
  let : Fact (Nat.Prime step.ell) := ⟨step.prime⟩
  exact CurveGeneratorOriginalBounds.complete_cost config.csharp p step.ell (cutoff p)
    config.verification config.integerRelation config.route (step_three step)
    (selected_bound config room step member)

theorem generator_native (config : Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config)
    (allocated : allocation p config.verification ≤ 2147483647) :
    SEAEtaEntryDomains.NativeDomain 2147483647
      (SEAElkiesRelationInput.input p step.ell config.integerRelation config.verification config.route) := by
  have room := allocation_room p config.verification allocated
  have within := selected_bound config (fun _ => room.1) step member
  have positive : 0 < step.ell := (by decide : 0 < 3).trans_le (step_three step)
  have expanded := CurveGeneratorLayoutBounds.expanded_bound step.ell (cutoff p) config.verification positive within
  exact CurveGeneratorNativeInputs.original_domain p step.ell config.verification 2147483647
    config.integerRelation config.route (step_three step) (by decide) (expanded.trans room.2)

theorem native_prefix_supported (config : Configuration p) (bits : p.size ≤ 3817)
    (terms : config.verification ≤ 512) :
    ∃ values steps, SchoofGeneratedAuxiliaryPrefix.ReadyPrefix config.csharp
      (SEAControllerGeneratedEntry.target config) (cutoff p) values steps ∧
      SEAControllerGeneratedEntry.selected config = steps ∧
      ∀ step ∈ steps,
        SEAEtaEntryDomains.NativeDomain 2147483647
          (SEAElkiesRelationInput.input p step.ell config.integerRelation config.verification config.route) := by
  have allocated := allocation_supported p config.verification bits terms
  have room := (allocation_room p config.verification allocated).1
  obtain ⟨values, steps, ready, selected⟩ := selected_ready config (fun _ => room)
  refine ⟨values, steps, ready, selected, ?_⟩
  intro step member
  exact generator_native config step (selected.symm ▸ member) allocated

end Cryptopals.SEACompactGeneratedAuxiliary
