import Fault66JointGoodEventBridge
import Fault66MeasuredPrefixBridge

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000
set_option linter.constructorNameAsVariable false

/-! Convert a counted good source event into a successful recorded child
when the trace records the corresponding sampled index at this history.
That trace-step equality is an explicit host correspondence premise. -/
namespace Cryptopals.Fault66JointGoodPrefix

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
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66MeasuredPrefixBridge

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)

noncomputable local instance : Fintype Point := Fintype.ofFinite _

attribute [local irreducible]
  Cryptopals.Fault66DirectConstructedTrace.hostIndex
  Cryptopals.Fault66DirectSampledTrace.sampledKey
  Cryptopals.Fault66CurveFreshFunctionLaw.candidateGoodWorlds
  Cryptopals.Fault66DirectChoiceTree.sourceKeep
  Cryptopals.Fault66JointTableMeasure.jointEvent
  Cryptopals.Fault66AcceptedTableMixture.keyTables
  Cryptopals.Fault66SourceTrialBridge.priorCollisions

theorem good_event_in_successful_child
    {Ω : Type*} (trace : Ω → List Nat)
    (frames : List Nat → SourceFrame)
    (Event : (Point × Point → Sample) → Prop)
    (sample : Ω → RawTable × EventFunctions Event)
    (history : List Nat) (ω : Ω)
    (good : sample ω ∈ jointEvent
      (eligibleKeys (frames history))
      (candidateGoodWorlds (frames history) Event))
    (step : ∃ tail,
      trace ω =
        (history ++ [(hostIndex (frames history)
          (sampledKey (sample ω).1) (sample ω).2.val).val]) ++ tail) :
    ω ∈ goodPrefix trace history
      (fun choice : Fin (choices frames history) =>
        keep frames history choice.val) := by
  let index : Fin (choices frames history) :=
    hostIndex (frames history) (sampledKey (sample ω).1)
      (sample ω).2.val
  have stop : sourceKeep (frames history) index = false := by
    exact joint_good_world_stops (frames history) Event
      (sample ω).1 (sample ω).2 good
  have keepStop : keep frames history index.val = false := by
    rw [keep_at_index frames history index]
    exact stop
  change ω ∈ ⋃ choice : Fin (choices frames history),
    if keep frames history choice.val then ∅ else
      prefixEvent trace (history ++ [choice.val])
  refine Set.mem_iUnion.mpr ⟨index, ?_⟩
  simp only [keepStop, Bool.false_eq_true, ↓reduceIte]
  exact step

end Cryptopals.Fault66JointGoodPrefix
