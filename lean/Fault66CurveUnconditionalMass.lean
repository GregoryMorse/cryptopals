import Fault66CurveStateMixture
import Fault66FiniteProductMeasure

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Remove the conditioning denominator from the curve's finite-state
mixture. The probability space is the finite uniform ideal source. -/
namespace Cryptopals.Fault66CurveUnconditionalMass

open MeasureTheory ProbabilityTheory
open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66CurveFreshFunctionLaw
open Cryptopals.Fault66AdaptiveFreshEvent
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66AdaptiveJointSourceLaw
open Cryptopals.Fault66FullWorldFiberLift
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66CurveStateMixture
open Cryptopals.Fault66FiniteProductMeasure

private abbrev Point := (curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

noncomputable local instance : Fintype Point := Fintype.ofFinite _

attribute [local irreducible]
  Cryptopals.Fault66AdaptiveJointSourceLaw.stateFibers
  Cryptopals.Fault66FullWorldFiberLift.eventWorlds
  Cryptopals.Fault66CurvePriorStateMixture.liftedFreshGood
  Cryptopals.Fault66AcceptedTableMixture.successfulTables

theorem curve_state_unconditional_good_mass
    {Past : Type*} [Fintype Past]
    [MeasurableSpace (Past × (RawTable × World))]
    [MeasurableSingletonClass (Past × (RawTable × World))]
    (frames : Past → SourceFrame) (Event : Past → World → Prop)
    (determined : ∀ past, ∀ first second : World,
      (∀ input ∈ (frames past).prior, first input = second input) →
      (Event past first ↔ Event past second))
    (eventNonempty : ∀ past, Nonempty (EventFunctions (Event past)))
    (basePositive : 0 < (stateFibers
      (fun past => successfulTables.product (eventWorlds (Event past)))).card) :
    let base := stateFibers
      (fun past => successfulTables.product (eventWorlds (Event past)))
    let successes := stateFibers
      (fun past => liftedFreshGood (frames past) (Event past))
    (uniformOn (↑(Finset.univ : Finset (Past × (RawTable × World))) :
      Set (Past × (RawTable × World)))).real (↑base : Set _) / 4097 ≤
      (uniformOn (↑(Finset.univ : Finset (Past × (RawTable × World))) :
        Set (Past × (RawTable × World)))).real (↑successes : Set _) := by
  classical
  intro base successes
  have included : successes ⊆ base :=
    state_fibers_mono
      (fun past => liftedFreshGood (frames past) (Event past))
      (fun past => successfulTables.product (eventWorlds (Event past)))
      (fun past => lifted_fresh_good_subset (frames past) (Event past))
  have ratio : (1 : ℝ) / 4097 ≤
      (uniformOn (↑base : Set (Past × (RawTable × World)))).real
        (↑successes : Set (Past × (RawTable × World))) := by
    simpa only [base, successes] using
      curve_state_mixture_lower frames Event determined eventNonempty basePositive
  have identity := uniform_univ_conditional_mass
    base successes included basePositive
  have nonnegative : (0 : ℝ) ≤
      (uniformOn (↑(Finset.univ : Finset (Past × (RawTable × World))) :
        Set (Past × (RawTable × World)))).real (↑base : Set _) :=
    measureReal_nonneg
  have scaled := mul_le_mul_of_nonneg_left ratio nonnegative
  calc
    (uniformOn (↑(Finset.univ : Finset (Past × (RawTable × World))) :
      Set (Past × (RawTable × World)))).real (↑base : Set _) / 4097 =
        (uniformOn (↑(Finset.univ : Finset (Past × (RawTable × World))) :
          Set (Past × (RawTable × World)))).real (↑base : Set _) *
          ((1 : ℝ) / 4097) := by ring
    _ ≤ (uniformOn (↑(Finset.univ : Finset (Past × (RawTable × World))) :
          Set (Past × (RawTable × World)))).real (↑base : Set _) *
        (uniformOn (↑base : Set (Past × (RawTable × World)))).real
          (↑successes : Set _) := scaled
    _ = (uniformOn (↑(Finset.univ : Finset (Past × (RawTable × World))) :
          Set (Past × (RawTable × World)))).real (↑successes : Set _) :=
      identity.symm

end Cryptopals.Fault66CurveUnconditionalMass
