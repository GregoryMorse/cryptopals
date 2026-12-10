import Fault66LiftedGoodHostIndex
import Fault66MeasuredPrefixBridge

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! A counted good pair enters the successful child event for one fixed
source frame family. The actual adaptive prior state and source law are
separate from this deterministic bridge. -/
namespace Cryptopals.Fault66FixedStateGoodPrefix

attribute [local irreducible] Finset.univ
  Cryptopals.Fault66FullWorldFiberLift.eventWorlds
  Cryptopals.Fault66CurvePriorStateMixture.liftedFreshGood

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66MeasuredPrefixBridge
open Cryptopals.Fault66LiftedGoodHostIndex

private abbrev Point := (curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

noncomputable def fixedTrace {Ω : Type*}
    (frames : List Nat → SourceFrame)
    (tables : List Nat → Ω → RawTable)
    (worlds : Ω → World) (run : Ω) : List Nat :=
  hostTrace frames (fun prior => sampledKey (tables prior run))
    (worlds run) attempts []

theorem fixed_state_good_prefix {Ω : Type*}
    (frames : List Nat → SourceFrame)
    (tables : List Nat → Ω → RawTable)
    (worlds : Ω → World) (Event : List Nat → World → Prop)
    (history : List Nat) (run : Ω)
    (short : history.length < attempts)
    (reached : run ∈ prefixEvent (fixedTrace frames tables worlds) history)
    (goodTable : (tables history run, worlds run) ∈
      liftedFreshGood (frames history) (Event history)) :
    run ∈ goodPrefix (fixedTrace frames tables worlds) history
      (fun choice : Fin (choices frames history) =>
        keep frames history choice.val) := by
  change ∃ tail, fixedTrace frames tables worlds run =
    history ++ tail at reached
  have reachedHost : ∃ tail,
      hostTrace frames (fun prior => sampledKey (tables prior run))
        (worlds run) attempts [] = history ++ tail := by
    simpa only [fixedTrace] using reached
  obtain ⟨choice, stopped, tail, next⟩ :=
    counted_good_host_child frames (fun prior => tables prior run)
      (worlds run) Event history short reachedHost goodTable
  refine Set.mem_iUnion.mpr ⟨choice, ?_⟩
  simp only [stopped, Bool.false_eq_true, ↓reduceIte]
  change ∃ suffix, fixedTrace frames tables worlds run =
    (history ++ [choice.val]) ++ suffix
  refine ⟨tail, ?_⟩
  simpa only [fixedTrace, List.append_assoc,
    List.singleton_append] using next

end Cryptopals.Fault66FixedStateGoodPrefix
