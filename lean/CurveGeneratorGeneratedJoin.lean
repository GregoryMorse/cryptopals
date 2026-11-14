import CurveGeneratorOriginalBounds
import CurveGeneratorReachedBounds
import CurveGeneratorNativeInputs
import CurveAuxiliaryGeneratedBounds

set_option autoImplicit false
set_option Elab.async false

/-! Generated controller auxiliaries discharge every external level cap.
Both hosts, coefficient contexts and Newton orders use one original-field
generator price. Residue/kernel/global controller substitution is R9.2b-4. -/
namespace Cryptopals.CurveGeneratorGeneratedJoin

open SchoofOddSelectorPublic (curveCutoff)
open SEASeriesReductionWork SEASeriesPowerSchedule
open CurveGeneratorLayoutBounds CurveGeneratorSeedBounds CurveGeneratorCoreInputs CurveGeneratorOriginalBounds

variable {p : Nat} [Fact (Nat.Prime p)]

abbrev Room (config : SEAObservationStepContext.Configuration p) : Prop :=
  config.csharp = true → 4*curveCutoff p ≤ 2147483647

def context (config : SEAObservationStepContext.Configuration p) := SEAElkiesRelationInput.context config.csharp p config.integerRelation
def price (config : SEAObservationStepContext.Configuration p) := generatorPrice p (curveCutoff p) config.verification

theorem auxiliary_three (step : SchoofPrimeResidue.Auxiliary p) : 3 ≤ step.ell := by
  have positive := step.positive
  change 3 ≤ 2*step.m+1
  omega

theorem layout (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config) (room : Room config) :
    SEAEtaParameterBounds.precision step.ell config.verification ≤ precisionCap (curveCutoff p) config.verification ∧
      SEAEtaParameterBounds.expanded step.ell config.verification ≤ expandedCap (curveCutoff p) config.verification ∧
      step.ell+2 ≤ curveCutoff p+2 := by
  have within := CurveAuxiliaryGeneratedBounds.sea_bounded config room step member
  have positive : 0 < step.ell := by have := auxiliary_three step; omega
  exact ⟨precision_bound _ _ _ positive within,expanded_bound _ _ _ positive within,by omega⟩

theorem generated_cost (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config) (room : Room config) :
    (SEAElkiesRelationWork.compute config.csharp p step.ell config.integerRelation config.verification config.route).work ≤ price config := by
  let : Fact (Nat.Prime step.ell) := ⟨step.prime⟩
  exact complete_cost config.csharp p step.ell (curveCutoff p) config.verification config.integerRelation config.route
    (auxiliary_three step) (CurveAuxiliaryGeneratedBounds.sea_bounded config room step member)

theorem generated_coefficients (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config) (room : Room config) (strict : step.ell < p) :
    SEAEtaNormalizeWork.InputsBounded
      (SEAElkiesRelationWork.relation config.csharp p step.ell config.integerRelation config.verification config.route).coefficients
      (curveCutoff p+1) (outputCap p.size (curveCutoff p) config.verification) := by
  let : Fact (Nat.Prime step.ell) := ⟨step.prime⟩
  exact coefficients_bound config.csharp p step.ell (curveCutoff p) config.verification config.integerRelation config.route
    (auxiliary_three step) strict (CurveAuxiliaryGeneratedBounds.sea_bounded config room step member)

theorem generated_rows (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config) (room : Room config) (strict : step.ell < p) :
    (SEAElkiesRelationWork.relation config.csharp p step.ell config.integerRelation config.verification config.route).coefficients.length ≤ curveCutoff p+2 := by
  let : Fact (Nat.Prime step.ell) := ⟨step.prime⟩
  exact rows_bound config.csharp p step.ell (curveCutoff p) config.verification config.integerRelation config.route
    (auxiliary_three step) strict (CurveAuxiliaryGeneratedBounds.sea_bounded config room step member)

theorem list_sum_bound (values : List (SchoofPrimeResidue.Auxiliary p)) (cost : SchoofPrimeResidue.Auxiliary p → Nat) (budget : Nat)
    (bounded : ∀ step ∈ values, cost step ≤ budget) : (values.map cost).sum ≤ values.length*budget := by
  induction values with
  | nil => simp only [List.map_nil,List.sum_nil,List.length_nil,Nat.zero_mul,le_refl]
  | cons step rest ih =>
      have first := bounded step List.mem_cons_self
      have later := ih (fun other member => bounded other (List.mem_cons_of_mem step member))
      simp only [List.map_cons,List.sum_cons,List.length_cons,Nat.add_mul,Nat.one_mul]
      omega

theorem generated_sum_cost (config : SEAObservationStepContext.Configuration p) (room : Room config) :
    ((SEAControllerGeneratedEntry.selected config).map
      (fun step => (SEAElkiesRelationWork.compute config.csharp p step.ell config.integerRelation config.verification config.route).work)).sum ≤
      CurveAuxiliaryGeneratedBounds.count p*price config :=
  (list_sum_bound _ _ _ (fun step member => generated_cost config step member room)).trans
    (Nat.mul_le_mul_right (price config) (CurveAuxiliaryGeneratedBounds.sea_count config room))

theorem actual_history (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config) (room : Room config) :
    ∀ row ∈ SEAEtaNewtonLoop.matrix (CurveGeneratorReachedBounds.report (context config) config.route step.ell config.verification),
      Bounded row (CurveGeneratorNewtonBounds.coefficientCap p.size (precisionCap (curveCutoff p) config.verification)
        (stagesCap (curveCutoff p)) (polynomialSlopeCap p.size (curveCutoff p) config.verification)) := by
  let : Fact (Nat.Prime step.ell) := ⟨step.prime⟩
  let : NeZero step.ell := ⟨by have := auxiliary_three step; omega⟩
  exact actual_history_bound (context config) config.route p.size step.ell (curveCutoff p) config.verification
    (context_bound config.csharp p config.integerRelation) (by have := auxiliary_three step; omega)
    (CurveAuxiliaryGeneratedBounds.sea_bounded config room step member)

theorem native_domain (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config) (room : Room config) (limit : Nat)
    (enough : 288 ≤ limit) (allocated : expandedCap (curveCutoff p) config.verification ≤ limit) :
    SEAEtaEntryDomains.NativeDomain limit (SEAElkiesRelationInput.input p step.ell config.integerRelation config.verification config.route) := by
  have within := CurveAuxiliaryGeneratedBounds.sea_bounded config room step member
  have cutoff : 0 < curveCutoff p := by unfold curveCutoff SchoofPrimeProductBound.bound; omega
  have precisionPositive : 0 < precisionCap (curveCutoff p) config.verification := by unfold precisionCap; omega
  have levelBound : curveCutoff p ≤ expandedCap (curveCutoff p) config.verification := Nat.le_mul_of_pos_right _ precisionPositive
  have precisionBound : precisionCap (curveCutoff p) config.verification ≤ expandedCap (curveCutoff p) config.verification := Nat.le_mul_of_pos_left _ cutoff
  have verificationBound : config.verification ≤ limit := by unfold precisionCap at precisionBound; omega
  refine ⟨enough,?_,?_,?_⟩
  · change -((limit : Int)+1) ≤ (step.ell : Int) ∧ (step.ell : Int) ≤ limit
    omega
  · change -((limit : Int)+1) ≤ (config.verification : Int) ∧ (config.verification : Int) ≤ limit
    omega
  · intro _
    change SEAEtaParameterBounds.expanded step.ell config.verification ≤ limit
    exact (expanded_bound _ _ _ (by have := auxiliary_three step; omega) within).trans allocated

theorem padded_cutoff_not_32bit (p verification : Nat) :
    2147483647 < CurveGeneratorLayoutBounds.expandedCap (SchoofPrimeProductBound.bound p) verification := by
  have level : 65536 ≤ SchoofPrimeProductBound.bound p := by unfold SchoofPrimeProductBound.bound; omega
  have precision : 65538 ≤ CurveGeneratorLayoutBounds.precisionCap (SchoofPrimeProductBound.bound p) verification := by
    unfold CurveGeneratorLayoutBounds.precisionCap
    omega
  have product := Nat.mul_le_mul level precision
  change 2147483647 < SchoofPrimeProductBound.bound p*CurveGeneratorLayoutBounds.precisionCap (SchoofPrimeProductBound.bound p) verification
  omega

end Cryptopals.CurveGeneratorGeneratedJoin
