import CurveAuxiliaryCrtPrice
import SchoofCounterGeneratedCore
import SEAControllerGeneratedEntry

set_option autoImplicit false
set_option Elab.async false

/-! Original-field envelopes for the actual generated classical and SEA
lists. The classical input has one final unused prime; only chosen indices
reach CRT. No list, favorable count or auxiliary bound is supplied by a caller. -/
namespace Cryptopals.CurveAuxiliaryGeneratedBounds

open SchoofOddSelectorPublic (curveCutoff)

def count (p : Nat) : Nat := p.size+6
def width (p : Nat) : Nat := (curveCutoff p).size
def collectionBits (p : Nat) : Nat := width p+(count p+1).size+4

theorem target_width (p target : Nat) (within : target≤4*p) : (2*target).size≤p.size+4 := by
  have targetBits := Nat.size_le_size (show 2*target≤8*p by omega)
  have product := SchoofCrtStepWork.product_bits 8 p 4 p.size (by decide) (Nat.le_refl _)
  omega

theorem fuel_count (p target : Nat) (within : target≤4*p) : SchoofOddSelectorProgram.fuel target≤count p := by
  have bits := target_width p target within
  unfold SchoofOddSelectorProgram.fuel count
  omega

theorem allowance_count (p target : Nat) (within : target≤4*p) : SchoofClassicalSelectorProgram.allowance target+1≤count p := by
  have bits := target_width p target within
  unfold SchoofClassicalSelectorProgram.allowance count
  omega

theorem chosen_length (field target : Nat) (odd : Bool) (inputs : List Nat) :
    (SchoofCounterSelectionWork.select field target odd inputs 1 0).chosen.length ≤ inputs.length := by
  have joined := congrArg List.length (SchoofCounterSelectionWork.visited_prefix field target odd inputs 1 0)
  simp only [List.length_append] at joined
  have filtered := SchoofCounterSelectionWork.chosen_filter field target odd inputs 1 0
  have bounded : ((SchoofCounterSelectionWork.select field target odd inputs 1 0).visited.filter (fun q => q≠field)).length≤
      (SchoofCounterSelectionWork.select field target odd inputs 1 0).visited.length := by
    apply List.length_filter_le
  rw [←filtered] at bounded
  omega

variable {p height : Nat} [Fact (Nat.Prime p)]

abbrev Room (config : SchoofCounterSelectedWork.Configuration p height) : Prop :=
  config.curve.csharp=true → 4*curveCutoff p≤2147483647

def classicalSteps (config : SchoofCounterSelectedWork.Configuration p height) (room : Room config) :=
  SchoofCounterSelectedWork.steps config (SchoofCounterGeneratedCore.inputs config) (SchoofCounterGeneratedCore.prime config room)

theorem inputs_count (config : SchoofCounterSelectedWork.Configuration p height) (room : Room config) :
    (SchoofCounterGeneratedCore.inputs config).length≤count p := by
  have target := SchoofCounterGeneratedCandidates.target_bound config
  by_cases odd : config.oddOnly=true
  · obtain ⟨values,meaning,equal,_⟩ := SchoofCounterGeneratedOddInputs.completed config room
    simp only [SchoofCounterGeneratedCore.inputs,ite_eq_left odd,equal]
    exact meaning.length.trans (fuel_count p _ target)
  · obtain ⟨values,done⟩ := SchoofCounterGeneratedCandidates.completed config room
    have visits : (SchoofCounterGeneratedCandidates.report config).visited.length≤
        SchoofClassicalSelectorProgram.allowance (SchoofCounterGeneratedCandidates.bound config) := done.meaning.length
    have capacity := allowance_count p _ target
    simp only [SchoofCounterGeneratedCore.inputs,ite_eq_right odd,SchoofCounterGeneratedCandidates.inputs,
      SchoofClassicalSelectionBridge.inputs,List.length_append,List.length_singleton]
    omega

theorem classical_count (config : SchoofCounterSelectedWork.Configuration p height) (room : Room config) :
    (classicalSteps config room).length≤count p := by
  have chosen := chosen_length p (SchoofCounterGeneratedCandidates.bound config) config.oddOnly
    (SchoofCounterGeneratedCore.inputs config)
  have input := inputs_count config room
  rw [classicalSteps,SchoofCounterSelectedWork.selected_length]
  exact chosen.trans input

theorem chosen_bounded (config : SchoofCounterSelectedWork.Configuration p height) (room : Room config) :
    ∀ q∈(SchoofCounterSelectedWork.selection config (SchoofCounterGeneratedCore.inputs config)).chosen, q≤curveCutoff p := by
  intro q member
  by_cases odd : config.oddOnly=true
  · obtain ⟨values,meaning,equal,_⟩ := SchoofCounterGeneratedOddInputs.completed config room
    have original := SchoofCounterSelectionWork.chosen_member p _ config.oddOnly
      (SchoofCounterGeneratedCore.inputs config) 1 0 q member
    simp only [SchoofCounterGeneratedCore.inputs,ite_eq_left odd,equal] at original
    exact meaning.bounded q original
  · obtain ⟨values,done⟩ := SchoofCounterGeneratedCandidates.completed config room
    have agreement := SchoofClassicalSelectionBridge.compute_agrees config.curve.csharp p
      (SchoofCounterGeneratedCandidates.bound config) (curveCutoff p) values done
    have actual : (SchoofCounterSelectedWork.selection config (SchoofCounterGeneratedCore.inputs config)).chosen=values := by
      simpa only [SchoofCounterSelectedWork.selection,SchoofCounterGeneratedCore.inputs,ite_eq_right odd,
        SchoofCounterGeneratedCandidates.inputs,SchoofCounterGeneratedCandidates.report,
        SchoofCounterGeneratedCandidates.bound,odd,Bool.false_eq_true,ite_false,SchoofClassicalSelectionBridge.selection] using agreement.chosen
    rw [actual] at member
    exact SchoofClassicalSelectorPublic.selected_bounded _ _ _ _ _ done q member

theorem classical_bounded (config : SchoofCounterSelectedWork.Configuration p height) (room : Room config) :
    ∀ step∈classicalSteps config room, SchoofCounterResidueWork.ell step≤curveCutoff p := by
  intro step member
  have present : SchoofCounterResidueWork.ell step∈(classicalSteps config room).map SchoofCounterResidueWork.ell :=
    List.mem_map.mpr ⟨step,member,rfl⟩
  rw [classicalSteps,SchoofCounterSelectedWork.selected_indices] at present
  exact chosen_bounded config room _ present

theorem classical_widths (config : SchoofCounterSelectedWork.Configuration p height) (room : Room config) :
    ∀ q∈(classicalSteps config room).map SchoofCounterResidueWork.ell, q.size≤width p := by
  intro q member
  obtain ⟨step,present,rfl⟩ := List.mem_map.mp member
  exact Nat.size_le_size (classical_bounded config room step present)

theorem classical_width_sum (config : SchoofCounterSelectedWork.Configuration p height) (room : Room config) :
    ((classicalSteps config room).map (fun step => (SchoofCounterResidueWork.ell step).size)).sum≤count p*width p := by
  have summed := CurveAuxiliaryCrtPrice.size_sum_le ((classicalSteps config room).map SchoofCounterResidueWork.ell)
    (width p) (classical_widths config room)
  simp only [List.map_map,Function.comp_def,List.length_map] at summed
  exact summed.trans (Nat.mul_le_mul_right _ (classical_count config room))

theorem classical_crt_price (config : SchoofCounterSelectedWork.Configuration p height) (room : Room config) :
    SchoofCrtLoopWork.moduliBudget ((classicalSteps config room).map SchoofCounterResidueWork.ell) 1≤
      CurveAuxiliaryCrtPrice.uniformBudget (count p) 1 (width p) :=
  CurveAuxiliaryCrtPrice.bounded_count_budget _ _ _ _
    (by simpa only [List.length_map] using classical_count config room) (classical_widths config room)

theorem maximum_bounded (steps : List (SchoofPrimeResidue.Auxiliary p)) (maximum : Nat) (positive : 1≤maximum)
    (bounded : ∀ step∈steps, step.ell≤maximum) : SEAObservationCollectionWork.maximum steps≤maximum := by
  induction steps with
  | nil => exact positive
  | cons first rest ih =>
      exact max_le (bounded first List.mem_cons_self) (ih (fun step member => bounded step (List.mem_cons_of_mem first member)))

theorem sea_count (config : SEAObservationStepContext.Configuration p)
    (room : config.csharp=true → 4*curveCutoff p≤2147483647) :
    (SEAControllerGeneratedEntry.selected config).length≤count p := by
  obtain ⟨values,steps,done,equal⟩ := SEAControllerGeneratedEntry.generated config room
  rw [equal]
  exact done.length.trans (fuel_count p _ (SEAControllerGeneratedEntry.target_bound config))

theorem sea_bounded (config : SEAObservationStepContext.Configuration p)
    (room : config.csharp=true → 4*curveCutoff p≤2147483647) :
    ∀ step∈SEAControllerGeneratedEntry.selected config, step.ell≤curveCutoff p := by
  obtain ⟨values,steps,done,equal⟩ := SEAControllerGeneratedEntry.generated config room
  rw [equal]
  exact done.bounded

theorem sea_maximum (config : SEAObservationStepContext.Configuration p)
    (room : config.csharp=true → 4*curveCutoff p≤2147483647) :
    SEAObservationCollectionWork.maximum (SEAControllerGeneratedEntry.selected config)≤curveCutoff p :=
  maximum_bounded _ _ (by unfold curveCutoff SchoofPrimeProductBound.bound; omega) (sea_bounded config room)

theorem sea_bits (config : SEAObservationStepContext.Configuration p)
    (room : config.csharp=true → 4*curveCutoff p≤2147483647) :
    SEAObservationCollectionWork.bits (SEAControllerGeneratedEntry.selected config)≤collectionBits p := by
  have maximum := Nat.size_le_size (sea_maximum config room)
  have length := Nat.size_le_size (Nat.add_le_add_right (sea_count config room) 1)
  unfold SEAObservationCollectionWork.bits collectionBits width
  omega

theorem sea_width_sum (config : SEAObservationStepContext.Configuration p)
    (room : config.csharp=true → 4*curveCutoff p≤2147483647) :
    ((SEAControllerGeneratedEntry.selected config).map (fun step => step.ell.size)).sum≤count p*width p := by
  have summed := CurveAuxiliaryCrtPrice.size_sum_le ((SEAControllerGeneratedEntry.selected config).map SchoofPrimeResidue.Auxiliary.ell)
    (width p) (by
      intro q member
      obtain ⟨step,present,rfl⟩ := List.mem_map.mp member
      exact Nat.size_le_size (sea_bounded config room step present))
  simp only [List.map_map,Function.comp_def,List.length_map] at summed
  exact summed.trans (Nat.mul_le_mul_right _ (sea_count config room))

theorem sea_counter_cap (config : SEAObservationStepContext.Configuration p) (limit : Nat)
    (room : config.csharp=true → 4*curveCutoff p≤2147483647) :
    SEAUniformAdministration.counterCap (SEAControllerGeneratedEntry.selected config) limit≤2*count p*(min p p.size*limit) := by
  have length := sea_count config room
  unfold SEAUniformAdministration.counterCap SEAUniformAdministration.matchCap
  gcongr

end Cryptopals.CurveAuxiliaryGeneratedBounds
