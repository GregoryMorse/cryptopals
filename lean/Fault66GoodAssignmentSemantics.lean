import Fault66JointSourceTrialMass
import Fault66SourceObservationSemantics
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Interpret an ideal six-bit assignment on the actual curve-point pair set
as a Boolean fault function. A good assignment makes every required clear
pair safe and the designated wrong-branch pair faulty; the source classifier
and victim oracle consequently produce the accepted correct observation. -/
namespace Cryptopals.Fault66GoodAssignmentSemantics

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66SourcePairEnvelope
open Cryptopals.Fault66ActualPairOutcomeCount
open Cryptopals.Fault66JointSourceTrialMass

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point

noncomputable def sampledFault (clear : Finset (Point × Point))
    (target : Point × Point) (assignment : GoodPairAssignment clear target)
    (left right : Point) : Bool := by
  classical
  exact if member : (left, right) ∈ insert target clear then
    decide (assignment.val ⟨(left, right), member⟩ = 0)
  else false

theorem sampled_fault_clear (clear : Finset (Point × Point))
    (target : Point × Point) (assignment : GoodPairAssignment clear target)
    (pair : Point × Point) (member : pair ∈ clear) :
    sampledFault clear target assignment pair.1 pair.2 = false := by
  classical
  unfold sampledFault
  split_ifs with listed
  · have same :
        (⟨pair, listed⟩ : PairInput clear target) =
          ⟨pair, Finset.mem_insert_of_mem member⟩ := Subtype.ext rfl
    rw [same]
    exact decide_eq_false (assignment.property.2 ⟨pair, member⟩)
  · exact False.elim (listed (Finset.mem_insert_of_mem member))

theorem sampled_fault_target (clear : Finset (Point × Point))
    (target : Point × Point) (assignment : GoodPairAssignment clear target) :
    sampledFault clear target assignment target.1 target.2 = true := by
  classical
  unfold sampledFault
  split_ifs with listed
  · have same :
        (⟨target, listed⟩ : PairInput clear target) =
          ⟨target, Finset.mem_insert_self _ _⟩ := Subtype.ext rfl
    have atTarget : assignment.val ⟨target, listed⟩ = 0 := by
      simpa only [same] using assignment.property.1
    exact decide_eq_true atTarget
  · exact False.elim (listed (Finset.mem_insert_self _ _))

theorem good_source_assignment_gives_accepted_observation
    (key : Fin (order - 1))
    (known later : List Bool) (actual targeted next : Bool)
    (assignment : GoodPairAssignment
      (clearInputs known (known ++ actual :: next :: later) targeted key)
      (targetInput known targeted key)) :
    let fullBits := known ++ actual :: next :: later
    let clear := clearInputs known fullBits targeted key
    let target := targetInput known targeted key
    let fault := sampledFault clear target assignment
    Cryptopals.FaultOracle.classify fault
        (Cryptopals.Fault66CurveInputInjective.scalarPoint key) known =
          some targeted ∧
      Cryptopals.FaultOracle.oracle fault
        (Cryptopals.Fault66CurveInputInjective.scalarPoint key)
        (Cryptopals.Fault66CurveInputInjective.scalarPoint key)
        fullBits = true := by
  classical
  dsimp
  let fullBits := known ++ actual :: next :: later
  let clear := clearInputs known fullBits targeted key
  let target := targetInput known targeted key
  let fault := sampledFault clear target assignment
  let base := Cryptopals.Fault66CurveInputInjective.scalarPoint key
  have clearPairs : ∀ pair ∈ requiredClearPairs known fullBits targeted,
      fault (pair.1 • base) (pair.2 • base) = false := by
    intro pair listed
    have included : inputPair pair key ∈ clear := by
      apply Finset.mem_image.mpr
      refine ⟨pair, ?_, rfl⟩
      simpa [clearCoefficients] using listed
    simpa only [fault, base, inputPair] using
      sampled_fault_clear clear target assignment (inputPair pair key) included
  have targetFault :
      let pair := targetedPair (Cryptopals.FaultOracle.coefficient 1 known)
        targeted
      fault (pair.1 • base) (pair.2 • base) = true := by
    simpa only [fault, target, targetInput, inputPair, base] using
      sampled_fault_target clear target assignment
  exact Cryptopals.Fault66SourceObservationSemantics.required_pair_pattern_gives_accepted_observation
    fault base known later actual targeted next clearPairs targetFault

theorem good_source_assignment_recovers_bit
    (key : Fin (order - 1))
    (known later : List Bool) (actual targeted next : Bool)
    (assignment : GoodPairAssignment
      (clearInputs known (known ++ actual :: next :: later) targeted key)
      (targetInput known targeted key)) :
    actual = !targeted := by
  let fullBits := known ++ actual :: next :: later
  let clear := clearInputs known fullBits targeted key
  let target := targetInput known targeted key
  let fault := sampledFault clear target assignment
  let base := Cryptopals.Fault66CurveInputInjective.scalarPoint key
  have accepted := good_source_assignment_gives_accepted_observation
    key known later actual targeted next assignment
  exact Cryptopals.FaultOracle.classify_no_fault_recovers_bit
    fault base known actual targeted next later accepted.1 accepted.2

end Cryptopals.Fault66GoodAssignmentSemantics
