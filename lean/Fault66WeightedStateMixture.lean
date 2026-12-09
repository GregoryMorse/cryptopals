import Fault66CurvePriorStateMixture
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Local finite counts give the same success share after any nonnegative
weighting of prior states. This does not assume that prior states are uniform.
The host still needs a theorem identifying its conditional source law. -/
namespace Cryptopals.Fault66WeightedStateMixture

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66SourceTrialBridge
open Cryptopals.Fault66CurveFreshFunctionLaw
open Cryptopals.Fault66AdaptiveFreshEvent
open Cryptopals.Fault66IdealOutcomeCount
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66FullWorldFiberLift
open Cryptopals.Fault66CurvePriorStateMixture

theorem weighted_fraction_lower
    {State : Type*} [Fintype State]
    (weight : State → ℝ) (total good : State → Nat)
    (weightNonneg : ∀ state, 0 ≤ weight state)
    (totalPositive : ∀ state, 0 < total state)
    (countBound : ∀ state, total state ≤ 4097 * good state) :
    (∑ state, weight state) / 4097 ≤
      ∑ state, weight state * ((good state : ℝ) / total state) := by
  have perState (state : State) :
      (1 : ℝ) / 4097 ≤ (good state : ℝ) / total state := by
    have totalReal : (0 : ℝ) < total state := by
      exact_mod_cast totalPositive state
    have countReal : (total state : ℝ) ≤ 4097 * good state := by
      exact_mod_cast countBound state
    apply (div_le_div_iff₀ (by norm_num : (0 : ℝ) < 4097) totalReal).2
    nlinarith
  calc
    (∑ state, weight state) / 4097 =
        (∑ state, weight state) * ((1 : ℝ) / 4097) := by ring
    _ = ∑ state, weight state * ((1 : ℝ) / 4097) := by
      rw [Finset.sum_mul]
    _ ≤ ∑ state, weight state * ((good state : ℝ) / total state) := by
      apply Finset.sum_le_sum
      intro state _
      exact mul_le_mul_of_nonneg_left (perState state) (weightNonneg state)

private abbrev Point := (curve 11279326).Point
private abbrev World := Point × Point → Sample

noncomputable local instance : Fintype Point := Fintype.ofFinite _

attribute [local irreducible]
  Cryptopals.Fault66FullWorldFiberLift.eventWorlds
  Cryptopals.Fault66CurvePriorStateMixture.liftedFreshGood
  Cryptopals.Fault66AcceptedTableMixture.successfulTables

theorem curve_weighted_state_lower
    {Past : Type*} [Fintype Past]
    (weight : Past → ℝ) (weightNonneg : ∀ past, 0 ≤ weight past)
    (frames : Past → SourceFrame) (Event : Past → World → Prop)
    (determined : ∀ past, ∀ first second : World,
      (∀ input ∈ (frames past).prior, first input = second input) →
      (Event past first ↔ Event past second))
    (eventNonempty : ∀ past, Nonempty (EventFunctions (Event past))) :
    (∑ past, weight past) / 4097 ≤
      ∑ past, weight past *
        (((liftedFreshGood (frames past) (Event past)).card : ℝ) /
          (successfulTables.card * (eventWorlds (Event past)).card : Nat)) := by
  classical
  have totalPositive (past : Past) :
      0 < successfulTables.card * (eventWorlds (Event past)).card := by
    have worldPositive : 0 < (eventWorlds (Event past)).card := by
      rw [event_worlds_card]
      exact Fintype.card_pos_iff.mpr (eventNonempty past)
    exact Nat.mul_pos successful_tables_positive worldPositive
  exact weighted_fraction_lower weight
    (fun past => successfulTables.card * (eventWorlds (Event past)).card)
    (fun past => (liftedFreshGood (frames past) (Event past)).card)
    weightNonneg totalPositive
    (fun past => local_curve_fiber_bound (frames past) (Event past)
      (determined past) (eventNonempty past))

end Cryptopals.Fault66WeightedStateMixture
