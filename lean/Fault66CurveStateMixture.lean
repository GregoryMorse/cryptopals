import Fault66CurvePriorStateMixture

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The curve-specific fresh-function count survives an arbitrary finite
mixture of reached prior states. This theorem is for the finite uniform
table/function model; it does not assert a law for deterministic SHA-256. -/
namespace Cryptopals.Fault66CurveStateMixture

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

private abbrev Point := (curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

noncomputable local instance : Fintype Point := Fintype.ofFinite _

attribute [local irreducible]
  Cryptopals.Fault66AdaptiveJointSourceLaw.stateFibers
  Cryptopals.Fault66FullWorldFiberLift.eventWorlds
  Cryptopals.Fault66CurvePriorStateMixture.liftedFreshGood
  Cryptopals.Fault66AcceptedTableMixture.successfulTables

theorem curve_state_mixture_lower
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
    (1 : ℝ) / 4097 ≤
      (uniformOn (↑base : Set (Past × (RawTable × World)))).real
        (↑successes : Set (Past × (RawTable × World))) := by
  exact adaptive_state_mixture_lower
    successfulTables
    (fun past => eventWorlds (Event past))
    (fun past => liftedFreshGood (frames past) (Event past))
    (fun past => lifted_fresh_good_subset (frames past) (Event past))
    (fun past => local_curve_fiber_bound (frames past) (Event past)
      (determined past) (eventNonempty past))
    basePositive

end Cryptopals.Fault66CurveStateMixture
