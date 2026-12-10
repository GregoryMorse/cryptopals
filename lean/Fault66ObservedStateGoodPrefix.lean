import Fault66FixedStateGoodPrefix
import Fault66ConstructedGoodChild
import Fault66FinitePriorTranscript

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Transport the fixed-frame successful child to the frame selected by
the actually observed prior state. This remains a deterministic statement;
no distribution for the next table or output function is inferred. -/
namespace Cryptopals.Fault66ObservedStateGoodPrefix

attribute [local irreducible] Finset.univ
  Cryptopals.Fault66FullWorldFiberLift.eventWorlds
  Cryptopals.Fault66CurvePriorStateMixture.liftedFreshGood

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66FinitePriorTranscript
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66PrefixChildPartition
open Cryptopals.Fault66MeasuredPrefixBridge
open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66FixedStateGoodPrefix
open Cryptopals.Fault66ConstructedGoodChild

private abbrev Point := (curve 11279326).Point
private abbrev World := Point × Point → Cryptopals.Fault66IdealOutcomeCount.Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

theorem fixed_trace_eq_constructed {Ω : Type*}
    (observed : ∀ stage : Fin 123, Ω → PriorTraceState stage)
    (frames : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → SourceFrame)
    (tables : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → Ω → RawTable)
    (worlds : Ω → World)
    (run : Ω) (stage : Fin 123) (state : PriorTraceState stage)
    (stateEq : observed stage run = state) :
    fixedTrace (frames stage state) (tables stage state) worlds run =
      constructedTrace observed frames tables worlds run stage := by
  simp only [fixedTrace, constructedTrace, stateEq]

private theorem good_prefix_transfer_at {Ω : Type*}
    (first second : Ω → List Nat) (run : Ω)
    (history : List Nat) {n : Nat} (successful : Fin n → Bool)
    (same : first run = second run)
    (member : run ∈ goodPrefix first history successful) :
    run ∈ goodPrefix second history successful := by
  obtain ⟨choice, inside⟩ := Set.mem_iUnion.mp member
  refine Set.mem_iUnion.mpr ⟨choice, ?_⟩
  by_cases stopped : successful choice
  · simp only [stopped, ↓reduceIte] at inside
    exact False.elim inside
  · simp only [stopped] at inside ⊢
    obtain ⟨tail, equal⟩ := inside
    refine ⟨tail, ?_⟩
    exact same.symm.trans equal

theorem observed_state_good_prefix {Ω : Type*}
    (observed : ∀ stage : Fin 123, Ω → PriorTraceState stage)
    (frames : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → SourceFrame)
    (tables : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → Ω → RawTable)
    (worlds : Ω → World)
    (Event : ∀ stage : Fin 123,
      PriorTraceState stage → List Nat → World → Prop)
    (run : Ω) (stage : Fin 123) (state : PriorTraceState stage)
    (history : List Nat)
    (stateEq : observed stage run = state)
    (short : history.length < attempts)
    (reached : run ∈ prefixEvent
      (fun run => constructedTrace observed frames tables worlds run stage)
      history)
    (goodTable : (tables stage state history run, worlds run) ∈
      liftedFreshGood (frames stage state history)
        (Event stage state history)) :
    run ∈ goodPrefix
      (fun run => constructedTrace observed frames tables worlds run stage)
      history
      (fun choice : Fin (choices (frames stage state) history) =>
        keep (frames stage state) history choice.val) := by
  have same := fixed_trace_eq_constructed observed frames tables worlds
    run stage state stateEq
  have reachedFixed : run ∈ prefixEvent
      (fixedTrace (frames stage state) (tables stage state) worlds)
      history := by
    obtain ⟨tail, equal⟩ := reached
    exact ⟨tail, same.trans equal⟩
  have fixedGood := fixed_state_good_prefix
    (frames stage state) (tables stage state) worlds
    (Event stage state) history run short reachedFixed goodTable
  exact good_prefix_transfer_at
    (fixedTrace (frames stage state) (tables stage state) worlds)
    (fun run => constructedTrace observed frames tables worlds run stage)
    run history
    (fun choice : Fin (choices (frames stage state) history) =>
      keep (frames stage state) history choice.val)
    same fixedGood

end Cryptopals.Fault66ObservedStateGoodPrefix
