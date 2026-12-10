import Fault66LiftedGoodHostIndex
import Fault66FinitePriorTranscript

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! The exact counted good table/output event enters a successful child of
the bounded trace constructed from first-accepted scalar words and one shared
output function. This is a per-run theorem, independent of source laws. -/
namespace Cryptopals.Fault66ConstructedGoodChild

attribute [local irreducible] Finset.univ

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66DirectSampledTrace
open Cryptopals.Fault66DirectConstructedTrace
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66LiftedGoodHostIndex

private abbrev Point := (curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

noncomputable def constructedTrace {Ω : Type*}
    (observed : ∀ stage : Fin 123, Ω → PriorTraceState stage)
    (frames : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → SourceFrame)
    (tables : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → Ω → RawTable)
    (worlds : Ω → World) (ω : Ω) (stage : Fin 123) : List Nat :=
  hostTrace (frames stage (observed stage ω))
    (fun history => sampledKey
      (tables stage (observed stage ω) history ω))
    (worlds ω) attempts []

theorem constructed_run_child {Ω : Type*}
    (observed : ∀ stage : Fin 123, Ω → PriorTraceState stage)
    (frames : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → SourceFrame)
    (tables : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → Ω → RawTable)
    (worlds : Ω → World)
    (Event : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → World → Prop)
    (ω : Ω) (stage : Fin 123) (history : List Nat)
    (short : history.length < attempts)
    (reached : ∃ tail,
      constructedTrace observed frames tables worlds ω stage =
        history ++ tail)
    (goodTable :
      (tables stage (observed stage ω) history ω, worlds ω) ∈
        liftedFreshGood (frames stage (observed stage ω) history)
          (Event stage (observed stage ω) history)) :
    ∃ choice : Fin (choices (frames stage (observed stage ω)) history),
      keep (frames stage (observed stage ω)) history choice.val = false ∧
        ∃ tail,
          constructedTrace observed frames tables worlds ω stage =
            history ++ choice.val :: tail := by
  change ∃ choice : Fin (choices
      (frames stage (observed stage ω)) history),
    keep (frames stage (observed stage ω)) history choice.val = false ∧
      ∃ tail,
        hostTrace (frames stage (observed stage ω))
          (fun prior => sampledKey
            (tables stage (observed stage ω) prior ω))
          (worlds ω) attempts [] =
            history ++ choice.val :: tail
  exact counted_good_host_child
    (frames stage (observed stage ω))
    (fun prior => tables stage (observed stage ω) prior ω)
    (worlds ω) (Event stage (observed stage ω))
    history short reached goodTable

end Cryptopals.Fault66ConstructedGoodChild
