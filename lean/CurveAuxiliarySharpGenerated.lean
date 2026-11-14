import CurveAuxiliarySharpSelectors
import CurveAuxiliaryGeneratedBounds
import CurveGeneratorGeneratedJoin

set_option autoImplicit false
set_option Elab.async false

/-! Sharper envelopes for the actual generated controller and classical
steps, including the last unused classical search. The output arrays and
their proof-level conversion are exactly the existing source computations. -/
namespace Cryptopals.CurveAuxiliarySharpGenerated

open SchoofOddSelectorPublic (curveCutoff)
open SchoofCounterSelectedWork

variable {p height : Nat} [Fact (Nat.Prime p)]

theorem sea_generated (config : SEAObservationStepContext.Configuration p)
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    ∃ values steps, SchoofGeneratedAuxiliaryPrefix.ReadyPrefix config.csharp (SEAControllerGeneratedEntry.target config)
      (CurveAuxiliarySharpProduct.bound p) values steps ∧ SEAControllerGeneratedEntry.selected config = steps := by
  have valid := (SEAObservationCurveEntry.accepted_iff config.csharp p config.a config.b).mp config.accepted
  obtain ⟨values,steps,done⟩ := CurveAuxiliarySharpSelectors.typed_complete config.csharp (SEAControllerGeneratedEntry.target config)
    valid.1 (SEAControllerGeneratedEntry.target_bound config) room
  exact ⟨values,steps,done,by simp only [SEAControllerGeneratedEntry.selected,SEAControllerGeneratedEntry.rawSelector,
    done.raw.returned,done.converted,Option.getD_some]⟩

theorem sea_bound (config : SEAObservationStepContext.Configuration p)
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    ∀ step ∈ SEAControllerGeneratedEntry.selected config, step.ell ≤ CurveAuxiliarySharpProduct.bound p := by
  obtain ⟨values,steps,done,equal⟩ := sea_generated config room
  rw [equal]
  exact done.bounded

theorem classical_inputs (config : Configuration p height) (room : CurveAuxiliaryGeneratedBounds.Room config) :
    ∀ q ∈ SchoofCounterGeneratedCore.inputs config, q ≤ 2*CurveAuxiliarySharpProduct.bound p := by
  by_cases odd : config.oddOnly = true
  · obtain ⟨values,meaning,_⟩ := CurveAuxiliarySharpSelectors.odd_complete config.curve.csharp p
      (SchoofCounterGeneratedCandidates.bound config) (SchoofCounterGeneratedCandidates.large config)
      (SchoofCounterGeneratedCandidates.target_bound config) room
    have equal : SchoofCounterGeneratedOddInputs.inputs config = values := by
      simp only [SchoofCounterGeneratedOddInputs.inputs,SchoofCounterGeneratedOddInputs.report,meaning.returned]
    simp only [SchoofCounterGeneratedCore.inputs,ite_eq_left odd,equal]
    intro q member
    have bound := meaning.bounded q member
    omega
  · obtain ⟨values,done⟩ := CurveAuxiliarySharpSelectors.classical_complete config.curve.csharp p
      (SchoofCounterGeneratedCandidates.bound config) (by have field := SchoofCounterGeneratedCandidates.large config; omega)
      (SchoofCounterGeneratedCandidates.target_bound config) room
    intro q member
    simp only [SchoofCounterGeneratedCore.inputs,ite_eq_right odd,SchoofCounterGeneratedCandidates.inputs,
      SchoofClassicalSelectionBridge.inputs] at member
    rcases List.mem_append.mp member with earlier | final
    · have bound := done.meaning.bounded q earlier
      omega
    · have equal := List.mem_singleton.mp final
      simpa only [equal,SchoofCounterGeneratedCandidates.report] using done.meaning.domain.within

theorem classical_chosen (config : Configuration p height) (room : CurveAuxiliaryGeneratedBounds.Room config) :
    ∀ q ∈ (selection config (SchoofCounterGeneratedCore.inputs config)).chosen, q ≤ CurveAuxiliarySharpProduct.bound p := by
  intro q member
  by_cases odd : config.oddOnly = true
  · obtain ⟨values,meaning,_⟩ := CurveAuxiliarySharpSelectors.odd_complete config.curve.csharp p
      (SchoofCounterGeneratedCandidates.bound config) (SchoofCounterGeneratedCandidates.large config)
      (SchoofCounterGeneratedCandidates.target_bound config) room
    have equal : SchoofCounterGeneratedOddInputs.inputs config = values := by
      simp only [SchoofCounterGeneratedOddInputs.inputs,SchoofCounterGeneratedOddInputs.report,meaning.returned]
    have original := SchoofCounterSelectionWork.chosen_member p _ config.oddOnly (SchoofCounterGeneratedCore.inputs config) 1 0 q member
    simp only [SchoofCounterGeneratedCore.inputs,ite_eq_left odd,equal] at original
    exact meaning.bounded q original
  · obtain ⟨values,done⟩ := CurveAuxiliarySharpSelectors.classical_complete config.curve.csharp p
      (SchoofCounterGeneratedCandidates.bound config) (by have field := SchoofCounterGeneratedCandidates.large config; omega)
      (SchoofCounterGeneratedCandidates.target_bound config) room
    have agreement := SchoofClassicalSelectionBridge.compute_agrees config.curve.csharp p
      (SchoofCounterGeneratedCandidates.bound config) (CurveAuxiliarySharpProduct.bound p) values done
    have actual : (selection config (SchoofCounterGeneratedCore.inputs config)).chosen = values := by
      simpa only [selection,SchoofCounterGeneratedCore.inputs,ite_eq_right odd,SchoofCounterGeneratedCandidates.inputs,
        SchoofCounterGeneratedCandidates.report,SchoofCounterGeneratedCandidates.bound,odd,Bool.false_eq_true,ite_false,
        SchoofClassicalSelectionBridge.selection] using agreement.chosen
    rw [actual] at member
    exact SchoofClassicalSelectorPublic.selected_bounded _ _ _ _ _ done q member

theorem classical_steps (config : Configuration p height) (room : CurveAuxiliaryGeneratedBounds.Room config) :
    ∀ step ∈ CurveAuxiliaryGeneratedBounds.classicalSteps config room,
      SchoofCounterResidueWork.ell step ≤ CurveAuxiliarySharpProduct.bound p := by
  intro step member
  have present : SchoofCounterResidueWork.ell step ∈
      (CurveAuxiliaryGeneratedBounds.classicalSteps config room).map SchoofCounterResidueWork.ell := List.mem_map.mpr ⟨step,member,rfl⟩
  rw [CurveAuxiliaryGeneratedBounds.classicalSteps,selected_indices] at present
  exact classical_chosen config room _ present

theorem generator_cost (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config)
    (room : config.csharp = true → 4*curveCutoff p ≤ 2147483647) :
    (SEAElkiesRelationWork.compute config.csharp p step.ell config.integerRelation config.verification config.route).work ≤
      CurveGeneratorOriginalBounds.generatorPrice p (CurveAuxiliarySharpProduct.bound p) config.verification := by
  let : Fact (Nat.Prime step.ell) := ⟨step.prime⟩
  exact CurveGeneratorOriginalBounds.complete_cost config.csharp p step.ell _ config.verification config.integerRelation config.route
    (CurveGeneratorGeneratedJoin.auxiliary_three step) (sea_bound config room step member)

theorem generator_native (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config)
    (allocated : config.csharp = true → CurveAuxiliarySharpProduct.allocation p config.verification ≤ 2147483647)
    (host : config.csharp = true) :
    SEAEtaEntryDomains.NativeDomain 2147483647 (SEAElkiesRelationInput.input p step.ell config.integerRelation config.verification config.route) := by
  have room : config.csharp = true → 4*curveCutoff p ≤ 2147483647 := fun selected => CurveAuxiliarySharpSelectors.room p config.verification (allocated selected)
  have within := sea_bound config room step member
  have positive : 0 < step.ell := by have := CurveGeneratorGeneratedJoin.auxiliary_three step; omega
  have expanded := CurveGeneratorLayoutBounds.expanded_bound step.ell (CurveAuxiliarySharpProduct.bound p) config.verification positive within
  have native := CurveAuxiliarySharpProduct.native_precision p config.verification (allocated host)
  exact CurveGeneratorNativeInputs.original_domain p step.ell config.verification 2147483647 config.integerRelation config.route
    (CurveGeneratorGeneratedJoin.auxiliary_three step) (by decide) (expanded.trans native)

end Cryptopals.CurveAuxiliarySharpGenerated
