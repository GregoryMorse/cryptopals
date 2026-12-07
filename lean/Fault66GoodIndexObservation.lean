import Fault66IndexedSourceHazard
import Fault66SourceObservationSemantics

set_option autoImplicit false
set_option Elab.async false
set_option linter.constructorNameAsVariable false

/-! A stopped ideal index has a concrete fresh scalar and good assignment.
This opens the indexed counting theorem for the host observation bridge.
It does not assert that deterministic SHA-256 supplies a uniform index. -/
namespace Cryptopals.Fault66GoodIndexObservation

open Cryptopals.Fault66IndexedSourceHazard
open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66SourcePairEnvelope
open Cryptopals.Fault66JointSourceTrialMass
open Cryptopals.Fault66ActualPairOutcomeCount
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.FaultOracle
open Cryptopals.Fault66CurveInputInjective
open Cryptopals.Fault66SourceObservationSemantics

private abbrev order : Nat := Cryptopals.ConcreteCurve.challenge60Order
private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point

theorem stopped_index_has_good_assignment
    (known fullBits : List Bool) (targeted : Bool)
    (prior : Finset (Point × Point))
    (index : Fin (Fintype.card (FullChoice known fullBits targeted)))
    (stopped : continues known fullBits targeted
      (Cryptopals.Fault66AdaptiveFreshnessMath.collisions
        (proposedPairs known fullBits).toFinset prior inputPair)
      index = false) :
    ∃ good : FreshGoodChoice known fullBits targeted
      (Cryptopals.Fault66AdaptiveFreshnessMath.collisions
        (proposedPairs known fullBits).toFinset prior inputPair),
      (Fintype.equivFin (FullChoice known fullBits targeted))
        (includeGood known fullBits targeted
          (Cryptopals.Fault66AdaptiveFreshnessMath.collisions
            (proposedPairs known fullBits).toFinset prior inputPair)
          good) = index := by
  classical
  let bad := Cryptopals.Fault66AdaptiveFreshnessMath.collisions
    (proposedPairs known fullBits).toFinset prior inputPair
  have member : index ∈ goodIndices known fullBits targeted bad := by
    by_contra absent
    have ongoing : continues known fullBits targeted bad index = true := by
      change decide (index ∉ goodIndices known fullBits targeted bad) = true
      exact decide_eq_true_eq.mpr absent
    have stopped' : continues known fullBits targeted bad index = false := by
      simpa only [bad] using stopped
    exact Bool.false_ne_true (stopped'.symm.trans ongoing)
  unfold goodIndices at member
  simp only [Finset.mem_image, Finset.mem_univ, true_and] at member
  obtain ⟨good, equality⟩ := member
  exact ⟨good, by simpa only [bad] using equality⟩

theorem good_assignment_forces_accepted_observation
    (known later : List Bool) (actual targeted next : Bool)
    (key : Fin (order - 1))
    (assignment : GoodPairAssignment
      (clearInputs known (known ++ actual :: next :: later) targeted key)
      (targetInput known targeted key))
    (fault : Point → Point → Bool)
    (consistent : ∀ input : PairInput
      (clearInputs known (known ++ actual :: next :: later) targeted key)
      (targetInput known targeted key),
      fault input.val.1 input.val.2 =
        decide (assignment.val input = 0)) :
    classify fault (scalarPoint key) known = some targeted ∧
      oracle fault (scalarPoint key) (scalarPoint key)
        (known ++ actual :: next :: later) = true := by
  have clear : ∀ pair ∈ requiredClearPairs known
      (known ++ actual :: next :: later) targeted,
      fault (pair.1 • scalarPoint key)
        (pair.2 • scalarPoint key) = false := by
    intro pair membership
    have coeff : pair ∈ clearCoefficients known
        (known ++ actual :: next :: later) targeted := by
      simpa only [clearCoefficients, List.mem_toFinset] using membership
    have included : inputPair pair key ∈ clearInputs known
        (known ++ actual :: next :: later) targeted key := by
      exact Finset.mem_image_of_mem (fun test => inputPair test key) coeff
    let input : PairInput
        (clearInputs known (known ++ actual :: next :: later) targeted key)
        (targetInput known targeted key) :=
      ⟨inputPair pair key, Finset.mem_insert_of_mem included⟩
    have nonzero : assignment.val input ≠ 0 := by
      simpa only [input] using
        assignment.property.2 ⟨inputPair pair key, included⟩
    have observed : fault input.val.1 input.val.2 = false := by
      simpa [nonzero] using consistent input
    simpa [inputPair, input] using observed
  have targetFault :
      let pair := targetedPair (coefficient 1 known) targeted
      fault (pair.1 • scalarPoint key)
        (pair.2 • scalarPoint key) = true := by
    let input : PairInput
        (clearInputs known (known ++ actual :: next :: later) targeted key)
        (targetInput known targeted key) :=
      ⟨targetInput known targeted key, Finset.mem_insert_self _ _⟩
    have zero : assignment.val input = 0 := by
      simpa only [input] using assignment.property.1
    have observed : fault input.val.1 input.val.2 = true := by
      simpa [zero] using consistent input
    simpa [targetInput, inputPair, input] using observed
  exact required_pair_pattern_gives_accepted_observation fault
      (scalarPoint key) known later actual targeted next clear targetFault

theorem indexed_stop_forces_host_acceptance
    (known later : List Bool) (actual targeted next : Bool)
    (prior : Finset (Point × Point))
    (key : Fin (order - 1))
    (outputs : Point × Point → Sample)
    (fault : Point → Point → Bool)
    (faultAgreement : ∀ pair,
      fault pair.1 pair.2 = decide (outputs pair = 0))
    (stopped : continues known (known ++ actual :: next :: later) targeted
      (Cryptopals.Fault66AdaptiveFreshnessMath.collisions
        (proposedPairs known (known ++ actual :: next :: later)).toFinset
        prior inputPair)
      ((Fintype.equivFin
        (FullChoice known (known ++ actual :: next :: later) targeted))
        (⟨key, fun input => outputs input.val⟩ :
          FullChoice known (known ++ actual :: next :: later) targeted)) =
      false) :
    key ∉ Cryptopals.Fault66AdaptiveFreshnessMath.collisions
      (proposedPairs known (known ++ actual :: next :: later)).toFinset
      prior inputPair ∧
    classify fault (scalarPoint key) known = some targeted ∧
      oracle fault (scalarPoint key) (scalarPoint key)
        (known ++ actual :: next :: later) = true := by
  classical
  let fullBits := known ++ actual :: next :: later
  let bad := Cryptopals.Fault66AdaptiveFreshnessMath.collisions
    (proposedPairs known fullBits).toFinset prior inputPair
  let actualChoice : FullChoice known fullBits targeted :=
    ⟨key, fun input => outputs input.val⟩
  have stopped' : continues known fullBits targeted bad
      ((Fintype.equivFin (FullChoice known fullBits targeted)) actualChoice) =
      false := by
    simpa only [fullBits, bad, actualChoice] using stopped
  obtain ⟨⟨⟨witnessKey, fresh⟩, assignment⟩, indexed⟩ :=
    stopped_index_has_good_assignment known fullBits targeted prior
      ((Fintype.equivFin (FullChoice known fullBits targeted)) actualChoice)
      stopped'
  have choiceEq :
      (includeGood known fullBits targeted bad
        ⟨⟨witnessKey, fresh⟩, assignment⟩) = actualChoice :=
    (Fintype.equivFin (FullChoice known fullBits targeted)).injective indexed
  have keyEq : witnessKey = key := congrArg Sigma.fst choiceEq
  subst key
  have assignmentEq : assignment.val =
      (fun input : PairInput
        (clearInputs known fullBits targeted witnessKey)
        (targetInput known targeted witnessKey) => outputs input.val) := by
    exact eq_of_heq (Sigma.mk.inj_iff.mp choiceEq).2
  have consistent : ∀ input : PairInput
      (clearInputs known fullBits targeted witnessKey)
      (targetInput known targeted witnessKey),
      fault input.val.1 input.val.2 =
        decide (assignment.val input = 0) := by
    intro input
    simpa only [assignmentEq] using faultAgreement input.val
  exact ⟨fresh, good_assignment_forces_accepted_observation
    known later actual targeted next witnessKey assignment fault consistent⟩

end Cryptopals.Fault66GoodIndexObservation
