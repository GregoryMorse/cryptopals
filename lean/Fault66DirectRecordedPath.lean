import Fault66DirectChoiceTree
import Fault66GoodIndexObservation
import Fault66FiniteHostCoverage

set_option autoImplicit false
set_option Elab.async false
set_option linter.constructorNameAsVariable false

/-! Deterministic link from each direct-tree choice to the point and fault
outputs a bounded host actually consumed. The realization premise contains
no uniformity assumption; the latter belongs to the reached-history law. -/
namespace Cryptopals.Fault66DirectRecordedPath

open Cryptopals.Fault66DirectChoiceTree
open Cryptopals.Fault66GoodIndexObservation
open Cryptopals.Fault66IndexedSourceHazard
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66FiniteHostCoverage
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66CurveInputInjective
open Cryptopals.FaultOracle

private abbrev order : Nat := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point

def ChoiceRealization (frame : SourceFrame)
    (index : Fin (sourceChoices frame))
    (point : Point) (fault : Point → Point → Bool) : Prop :=
  ∃ (key : Fin (order - 1)) (outputs : Point × Point → Sample),
    point = scalarPoint key ∧
    index = (Fintype.equivFin
      (FullChoice frame.known (fullBits frame) frame.targeted))
      (⟨key, fun input => outputs input.val⟩ :
        FullChoice frame.known (fullBits frame) frame.targeted) ∧
    ∀ pair, fault pair.1 pair.2 = decide (outputs pair = 0)

theorem realized_stop_is_accepted
    (frame : SourceFrame)
    (index : Fin (sourceChoices frame))
    (point : Point) (fault : Point → Point → Bool)
    (realized : ChoiceRealization frame index point fault)
    (stopped : sourceKeep frame index = false) :
    classify fault point frame.known = some frame.targeted ∧
      oracle fault point point (fullBits frame) = true := by
  rcases frame with
    ⟨known, later, actual, targeted, next, prior, different,
      knownLength, fullLength, canonical, priorCap⟩
  dsimp only [sourceChoices, sourceKeep, fullBits, priorCollisions]
    at realized stopped ⊢
  obtain ⟨key, outputs, pointEq, indexEq, faultAgreement⟩ := realized
  subst point
  subst index
  have accepted := indexed_stop_forces_host_acceptance
    known later actual targeted next prior key outputs fault faultAgreement
    stopped
  exact accepted.2

end Cryptopals.Fault66DirectRecordedPath
