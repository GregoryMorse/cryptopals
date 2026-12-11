import FinitePullbackGoodPair
import Fault66ActualReachedMixture

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000

/-! Extract the actual next table and shared output function from the
source-coordinate good cell, keeping the large coordinate split opaque. -/
namespace Cryptopals.Fault66WitnessGoodCoordinates

open Cryptopals.FiniteFreeTailGoodMass
open Cryptopals.FinitePullbackGoodPair
open Cryptopals.Fault66ActualReachedMixture
open Cryptopals.Fault66ActualSourceCoordinates
open Cryptopals.Fault66IndexedSourceCoordinates
open Cryptopals.Fault66IndexedPriorQuerySet
open Cryptopals.Fault66ActualCompletedHistory
open Cryptopals.Fault66GlobalPriorFrames
open Cryptopals.Fault66CurvePriorStateMixture
open Cryptopals.Fault66ReachedCellGoodMass
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66IdealOutcomeCount

attribute [local irreducible]
  Cryptopals.Fault66ActualSourceCoordinates.sourceReordered
  Cryptopals.Fault66CurvePriorStateMixture.liftedFreshGood

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point
private abbrev World := Point × Point → Sample
private abbrev RawTable := Fin 256 → Fin (2 * 2 ^ 124)
private abbrev requests :=
  Cryptopals.Fault66AdaptiveHazardBudget.allocatedTrials
private abbrev RawSource := Fin requests → RawTable
private abbrev Source := RawSource × World
private abbrev attempts :=
  Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
private abbrev PriorRaw (stage : Fin 123) (count : Nat) :=
  PriorSlot stage count → RawTable
private abbrev Tail (stage : Fin 123) (count : Nat)
    (within : count < attempts) :=
  LaterSlot stage count within → RawTable
private abbrev Coordinates (stage : Fin 123) (count : Nat)
    (within : count < attempts) :=
  ((PriorRaw stage count × Tail stage count within) ×
    (RawTable × World))

theorem good_for_witness_pair
    (templates : Fin 123 → List Nat → SourceFrame)
    (full : List Bool)
    (stage : Fin 123) (history : List Nat)
    (within : history.length < attempts)
    (witness source : Source)
    (member : source ∈ goodForWitness templates full stage history
      within witness) :
    let completed := completedHistory templates
      (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
      (fun _ => witness.2) full ()
    let completedBound : ∀ previous,
      (completed previous).length ≤ attempts :=
      fun previous => completed_history_bound templates
        (fun sourceSlot (_ : Unit) => witness.1 sourceSlot)
        (fun _ => witness.2) full () previous
    let frame := globalFrames templates
      (sourceKeys witness.1) completed completedBound stage history
    let old := (sourceReordered stage history.length within witness).1.1
    let inputs := priorQuerySet templates stage history.length
      completed history old
    (sourceReordered stage history.length within source).2 ∈
      liftedFreshGood frame (fiberEvent inputs witness.2) := by
  intro completed completedBound frame old inputs
  let split : Source ≃ Coordinates stage history.length within :=
    sourceReordered stage history.length within
  have cellMember : source ∈ pullbackCell split
      (goodCell (Tail := Tail stage history.length within) old
        (liftedFreshGood frame (fiberEvent inputs witness.2))) := by
    change source ∈ pullbackCell
      (sourceReordered stage history.length within)
      (goodCell (Tail := Tail stage history.length within) old
        (liftedFreshGood frame (fiberEvent inputs witness.2))) at member
    exact member
  exact @pullback_good_pair Source (PriorRaw stage history.length)
    (Tail stage history.length within) RawTable World
    (tailFintype stage history.length within)
    split old (liftedFreshGood frame (fiberEvent inputs witness.2))
    source cellMember

end Cryptopals.Fault66WitnessGoodCoordinates
