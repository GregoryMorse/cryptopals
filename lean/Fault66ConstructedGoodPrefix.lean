import Fault66ConstructedTraceNext
import Fault66JointGoodPrefix

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000
set_option linter.constructorNameAsVariable false

/-! The ideal constructed trace uses the sampled scalar at each prefix.
On a counted good event, a reached nonterminal prefix therefore extends
to a successful child. No probability law is assumed here. -/
namespace Cryptopals.Fault66ConstructedGoodPrefix

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66CurveFreshFunctionLaw
open Cryptopals.Fault66AdaptiveFreshEvent
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66JointTableMeasure
open Cryptopals.Fault66JointGoodEventBridge
open Cryptopals.Fault66JointGoodPrefix
open Cryptopals.Fault66ConstructedTraceNext
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66MeasuredPrefixBridge

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

noncomputable local instance : Fintype Point := Fintype.ofFinite _

noncomputable def sourceTrace {Ω : Type*}
    (frames : List Nat → SourceFrame)
    (draws : Ω → List Nat → RawTable)
    (worlds : Ω → Point × Point → Sample)
    (remaining : Nat) (ω : Ω) : List Nat :=
  hostTrace frames (fun history => sampledKey (draws ω history))
    (worlds ω) remaining []

attribute [local irreducible]
  Cryptopals.Fault66DirectConstructedTrace.hostIndex
  Cryptopals.Fault66DirectSampledTrace.sampledKey
  Cryptopals.Fault66CurveFreshFunctionLaw.candidateGoodWorlds
  Cryptopals.Fault66DirectChoiceTree.sourceKeep
  Cryptopals.Fault66JointTableMeasure.jointEvent
  Cryptopals.Fault66AcceptedTableMixture.keyTables
  Cryptopals.Fault66SourceTrialBridge.priorCollisions

theorem constructed_good_event_in_prefix
    {Ω : Type*}
    (frames : List Nat → SourceFrame)
    (Event : (Point × Point → Sample) → Prop)
    (draws : Ω → List Nat → RawTable)
    (worlds : Ω → EventFunctions Event)
    (remaining : Nat) (seen : List Nat) (ω : Ω)
    (short : seen.length < remaining)
    (reached : ∃ suffix,
      sourceTrace frames draws (fun run => (worlds run).val)
        remaining ω = seen ++ suffix)
    (good : (draws ω seen, worlds ω) ∈
      jointEvent (eligibleKeys (frames seen))
        (candidateGoodWorlds (frames seen) Event)) :
    ω ∈ goodPrefix
      (sourceTrace frames draws (fun run => (worlds run).val) remaining)
      seen (fun choice : Fin (choices frames seen) =>
        keep frames seen choice.val) := by
  have next := host_trace_next_after_prefix frames
    (fun history => sampledKey (draws ω history)) (worlds ω).val
    remaining [] seen short reached
  have step : ∃ suffix,
      sourceTrace frames draws (fun run => (worlds run).val)
        remaining ω =
        (seen ++ [(hostIndex (frames seen)
          (sampledKey (draws ω seen)) (worlds ω).val).val]) ++ suffix := by
    simpa only [sourceTrace, List.nil_append] using next
  exact good_event_in_successful_child
    (sourceTrace frames draws (fun run => (worlds run).val) remaining)
    frames Event (fun run => (draws run seen, worlds run)) seen ω
    good step

end Cryptopals.Fault66ConstructedGoodPrefix
