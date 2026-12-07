import Fault66JointSourceTrialMass
import Fault66VariableChoiceComposition
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! Embed fresh, correct source-shaped ideal assignments into the complete
joint scalar/output choice space. The image is the finite success set. This
turns the joint cardinality theorem into an explicit indexed continuation
predicate, without claiming that SHA-256 supplies uniform assignments. -/
namespace Cryptopals.Fault66IndexedSourceHazard

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourcePairEnvelope
open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66ActualPairOutcomeCount
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66JointSourceTrialMass

private abbrev order : Nat := challenge60Order
private abbrev Point := (curve 11279326).Point

abbrev FullChoice (known fullBits : List Bool) (targeted : Bool) :=
  Σ key : Fin (order - 1),
    PairInput (clearInputs known fullBits targeted key)
      (targetInput known targeted key) → Sample

abbrev FreshGoodChoice (known fullBits : List Bool) (targeted : Bool)
    (bad : Finset (Fin (order - 1))) :=
  Σ key : {key : Fin (order - 1) // key ∉ bad},
    GoodPairAssignment (clearInputs known fullBits targeted key.val)
      (targetInput known targeted key.val)

def includeGood (known fullBits : List Bool) (targeted : Bool)
    (bad : Finset (Fin (order - 1))) :
    FreshGoodChoice known fullBits targeted bad →
      FullChoice known fullBits targeted
  | ⟨key, assignment⟩ => ⟨key.val, assignment.val⟩

theorem include_good_injective (known fullBits : List Bool) (targeted : Bool)
    (bad : Finset (Fin (order - 1))) :
    Function.Injective (includeGood known fullBits targeted bad) := by
  intro ⟨firstKey, firstGood⟩ ⟨secondKey, secondGood⟩ equal
  have keys : firstKey.val = secondKey.val := congrArg Sigma.fst equal
  have keyEq : firstKey = secondKey := Subtype.ext keys
  subst secondKey
  have values : firstGood.val = secondGood.val := by
    exact eq_of_heq (Sigma.mk.inj_iff.mp equal).2
  have goodEq : firstGood = secondGood := Subtype.ext values
  subst secondGood
  rfl

noncomputable def goodIndices (known fullBits : List Bool)
    (targeted : Bool) (bad : Finset (Fin (order - 1))) :
    Finset (Fin (Fintype.card (FullChoice known fullBits targeted))) := by
  classical
  exact Finset.univ.image (fun good : FreshGoodChoice known fullBits
    targeted bad =>
      (Fintype.equivFin (FullChoice known fullBits targeted))
        (includeGood known fullBits targeted bad good))

theorem good_indices_card (known fullBits : List Bool) (targeted : Bool)
    (bad : Finset (Fin (order - 1))) :
    (goodIndices known fullBits targeted bad).card =
      Fintype.card (FreshGoodChoice known fullBits targeted bad) := by
  classical
  unfold goodIndices
  rw [Finset.card_image_of_injective]
  · simp
  · intro first second equal
    exact include_good_injective known fullBits targeted bad
      ((Fintype.equivFin (FullChoice known fullBits targeted)).injective equal)

noncomputable def continues (known fullBits : List Bool) (targeted : Bool)
    (bad : Finset (Fin (order - 1)))
    (choice : Fin (Fintype.card (FullChoice known fullBits targeted))) : Bool := by
  classical
  exact decide (choice ∉ goodIndices known fullBits targeted bad)

theorem indexed_source_hazard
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
    let choices := Fintype.card (FullChoice known fullBits targeted)
    4097 * ((Finset.univ : Finset (Fin choices)).filter
      (fun choice => continues known fullBits targeted bad choice = true)).card ≤
      4096 * choices := by
  classical
  dsimp
  let fullBits := known ++ actual :: next :: later
  let bad := Cryptopals.Fault66AdaptiveFreshnessMath.collisions
    (proposedPairs known fullBits).toFinset prior inputPair
  have fraction :=
    Cryptopals.Fault66JointSourceTrialMass.source_joint_conditional_fraction
      known later actual targeted next prior different knownLength fullLength
      canonical priorCap
  have fraction' : Fintype.card (FullChoice known fullBits targeted) ≤
      4097 * Fintype.card (FreshGoodChoice known fullBits targeted bad) :=
    fraction
  let all : Finset (Fin (Fintype.card (FullChoice known fullBits targeted))) :=
    Finset.univ
  let goodSet := goodIndices known fullBits targeted bad
  have goodFilter :
      (all.filter (fun choice => choice ∈ goodSet)).card =
        Fintype.card (FreshGoodChoice known fullBits targeted bad) := by
    have same : all.filter (fun choice => choice ∈ goodSet) = goodSet := by
      ext choice
      simp [all]
    rw [same]
    exact good_indices_card known fullBits targeted bad
  have badFilter :
      (all.filter (fun choice =>
        continues known fullBits targeted bad choice = true)).card =
      (all.filter (fun choice => choice ∉ goodSet)).card := by
    congr 1
  have partition := Finset.card_filter_add_card_filter_not
    (s := all) (fun choice => choice ∈ goodSet)
  have allCard : all.card = Fintype.card (FullChoice known fullBits targeted) := by
    simp [all]
  have badCount :
      ((Finset.univ : Finset
        (Fin (Fintype.card (FullChoice known fullBits targeted)))).filter
        (fun choice => continues known fullBits targeted bad choice = true)).card =
      Fintype.card (FullChoice known fullBits targeted) -
        Fintype.card (FreshGoodChoice known fullBits targeted bad) := by
    change (all.filter (fun choice =>
      continues known fullBits targeted bad choice = true)).card = _
    rw [badFilter]
    omega
  have arithmetic :
      4097 * (Fintype.card (FullChoice known fullBits targeted) -
        Fintype.card (FreshGoodChoice known fullBits targeted bad)) ≤
      4096 * Fintype.card (FullChoice known fullBits targeted) := by
    omega
  simpa only [badCount, fullBits, bad] using arithmetic

end Cryptopals.Fault66IndexedSourceHazard
