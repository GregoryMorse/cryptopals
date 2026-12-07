import Fault66SourceOutcomeMass
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Count the joint candidate-scalar and ideal output assignment space for
one source-shaped trial. Excluding candidate scalars whose proposed inputs
meet earlier queried inputs removes at most the certified collision count;
the remaining keys each have the same exact good/total assignment mass. -/
namespace Cryptopals.Fault66JointSourceTrialMass

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourcePairEnvelope
open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66ActualPairOutcomeCount
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66IdealPerPointNumerics

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point

def clearCoefficients (known fullBits : List Bool) (targeted : Bool) :
    Finset (Nat × Nat) :=
  (requiredClearPairs known fullBits targeted).toFinset

def clearInputs (known fullBits : List Bool) (targeted : Bool)
    (key : Fin (order - 1)) : Finset (Point × Point) :=
  (clearCoefficients known fullBits targeted).image
    (fun pair => inputPair pair key)

def targetInput (known : List Bool) (targeted : Bool)
    (key : Fin (order - 1)) : Point × Point :=
  inputPair
    (targetedPair (Cryptopals.FaultOracle.coefficient 1 known) targeted) key

private theorem dependent_joint_count {K : Type*} [Fintype K]
    [DecidableEq K] (outcome good : K → Type*)
    [∀ key, Fintype (outcome key)] [∀ key, Fintype (good key)]
    (bad : Finset K) (total success : Nat)
    (eachTotal : ∀ key, Fintype.card (outcome key) = total)
    (eachGood : ∀ key, Fintype.card (good key) = success) :
    Fintype.card (Σ key : K, outcome key) = Fintype.card K * total ∧
      Fintype.card (Σ key : {key : K // key ∉ bad}, good key.val) =
        (Fintype.card K - bad.card) * success := by
  classical
  constructor
  · rw [Fintype.card_sigma]
    simp [eachTotal]
  · rw [Fintype.card_sigma]
    simp only [eachGood, Finset.sum_const, nsmul_eq_mul,
      Finset.card_univ]
    have badCard : Fintype.card {key : K // key ∈ bad} = bad.card := by
      simp
    rw [Fintype.card_subtype_compl (fun key : K => key ∈ bad)]
    simp [badCard]

theorem source_joint_assignment_counts
    (known later : List Bool) (actual targeted next : Bool)
    (bad : Finset (Fin (order - 1)))
    (different : actual ≠ targeted)
    (knownLength : known.length ≤ 122)
    (canonical : Cryptopals.FaultOracle.coefficient 1
      (known ++ actual :: next :: later) < order) :
    let fullBits := known ++ actual :: next :: later
    let safe := (clearCoefficients known fullBits targeted).card
    Fintype.card (Σ key : Fin (order - 1),
      PairInput (clearInputs known fullBits targeted key)
        (targetInput known targeted key) → Sample) =
        (order - 1) * idealTotalMass safe ∧
      Fintype.card (Σ key : {key : Fin (order - 1) // key ∉ bad},
        GoodPairAssignment (clearInputs known fullBits targeted key.val)
          (targetInput known targeted key.val)) =
        ((order - 1) - bad.card) * idealSuccessMass safe := by
  classical
  dsimp
  have counts (key : Fin (order - 1)) :=
    Cryptopals.Fault66SourceOutcomeMass.source_curve_pair_assignment_count
      key known later actual targeted next different knownLength canonical
  have joined := dependent_joint_count
    (fun key : Fin (order - 1) =>
      PairInput (clearInputs known (known ++ actual :: next :: later)
        targeted key) (targetInput known targeted key) → Sample)
    (fun key : Fin (order - 1) =>
      GoodPairAssignment (clearInputs known
        (known ++ actual :: next :: later) targeted key)
        (targetInput known targeted key))
    bad
    (idealTotalMass (clearCoefficients known
      (known ++ actual :: next :: later) targeted).card)
    (idealSuccessMass (clearCoefficients known
      (known ++ actual :: next :: later) targeted).card)
    (fun key => (counts key).2)
    (fun key => (counts key).1)
  simpa [order] using joined

theorem source_joint_conditional_fraction
    (known later : List Bool) (actual targeted next : Bool)
    (prior : Finset (Point × Point))
    (different : actual ≠ targeted)
    (knownLength : known.length ≤ 122)
    (fullLength : (known ++ actual :: next :: later).length = 124)
    (canonical : Cryptopals.FaultOracle.coefficient 1
      (known ++ actual :: next :: later) < order)
    (priorCap : prior.card ≤ allocatedTrials * callsPerTrial) :
    let fullBits := known ++ actual :: next :: later
    let bad := Cryptopals.Fault66AdaptiveFreshnessMath.collisions
      (proposedPairs known fullBits).toFinset prior inputPair
    Fintype.card (Σ key : Fin (order - 1),
      PairInput (clearInputs known fullBits targeted key)
        (targetInput known targeted key) → Sample) ≤
      4097 * Fintype.card
        (Σ key : {key : Fin (order - 1) // key ∉ bad},
          GoodPairAssignment (clearInputs known fullBits targeted key.val)
            (targetInput known targeted key.val)) := by
  classical
  dsimp
  let fullBits := known ++ actual :: next :: later
  let bad := Cryptopals.Fault66AdaptiveFreshnessMath.collisions
    (proposedPairs known fullBits).toFinset prior inputPair
  have counts := source_joint_assignment_counts known later actual targeted
    next bad different knownLength canonical
  have safeCap : (clearCoefficients known fullBits targeted).card ≤ 264 := by
    simpa only [clearCoefficients, fullBits] using
      required_clear_card_cap known fullBits targeted fullLength
  have fraction := source_shaped_fresh_fraction known fullBits prior
    knownLength fullLength canonical priorCap
    (clearCoefficients known fullBits targeted).card safeCap
  rw [counts.1, counts.2]
  simpa only [clearCoefficients, fullBits, bad] using fraction

end Cryptopals.Fault66JointSourceTrialMass
