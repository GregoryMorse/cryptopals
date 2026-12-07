import Fault66CurveInputInjective
import Fault66IdealTraceBound
import Fault66RebudgetedFullWidth
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false
set_option exponentiation.threshold 500000

/-! Conditional finite random-oracle accounting. Uniformly sample a nonzero
scalar of the certified prime-order base point. The collision lemma bounds
the fraction of scalar choices whose proposed fault inputs reuse an earlier
pair. For the remaining choices, a separate fresh-output hypothesis grants
the ideal success mass. The resulting per-trial success fraction is at least
1/4097; the 123-stage allocation still beats 2^-128. None of these theorems
asserts a distributional property of deterministic SHA-256. -/
namespace Cryptopals.Fault66AdaptiveHazardBudget

open Cryptopals.ConcreteCurve
open Cryptopals.Fault66AdaptiveFreshnessMath
open Cryptopals.Fault66CurveInputInjective
open Cryptopals.Fault66IdealPerPointNumerics

private abbrev Point := (curve 11279326).Point
private abbrev order : Nat := challenge60Order

def allocatedTrials : Nat :=
  123 * Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage

def callsPerTrial : Nat := 4 * 125 - 4

theorem allocated_trials_exact : allocatedTrials = 52899840 := by decide
theorem calls_per_trial_exact : callsPerTrial = 496 := by decide

theorem all_history_collision_room :
    4097 * (allocatedTrials * callsPerTrial * callsPerTrial) ≤
      order - 1 := by decide

def inputPair (test : Nat × Nat) (key : Fin (order - 1)) :
    Point × Point :=
  (test.1 • scalarPoint key, test.2 • scalarPoint key)

theorem input_pair_injective (test : Nat × Nat)
    (positive : 0 < test.1) (below : test.1 < order) :
    Function.Injective (inputPair test) := by
  exact pair_input_injective test.1 test.2 positive below

theorem source_shape_collision_cap
    (tests : Finset (Nat × Nat)) (prior : Finset (Point × Point))
    (positive : ∀ test ∈ tests, 0 < test.1 ∧ test.1 < order)
    (testsCap : tests.card ≤ callsPerTrial)
    (priorCap : prior.card ≤ allocatedTrials * callsPerTrial) :
    (collisions tests prior inputPair).card ≤
      allocatedTrials * callsPerTrial * callsPerTrial := by
  have injective : ∀ test ∈ tests, Function.Injective (inputPair test) := by
    intro test membership
    exact input_pair_injective test
      (positive test membership).1 (positive test membership).2
  have count := collision_card_le tests prior inputPair injective
  have product := Nat.mul_le_mul testsCap priorCap
  have rearranged :
      callsPerTrial * (allocatedTrials * callsPerTrial) =
        allocatedTrials * callsPerTrial * callsPerTrial := by ring
  exact count.trans (by simpa only [rearranged] using product)

theorem weighted_fresh_success (keys bad total success : Nat)
    (room : 4097 * bad ≤ keys)
    (ideal : total ≤ 4096 * success) :
    keys * total ≤ 4097 * ((keys - bad) * success) := by
  have fresh : 4096 * keys ≤ 4097 * (keys - bad) := by omega
  calc
    keys * total ≤ keys * (4096 * success) :=
      Nat.mul_le_mul_left keys ideal
    _ = (4096 * keys) * success := by ring
    _ ≤ (4097 * (keys - bad)) * success :=
      Nat.mul_le_mul_right success fresh
    _ = 4097 * ((keys - bad) * success) := by ring

theorem curve_fresh_success_fraction
    (tests : Finset (Nat × Nat)) (prior : Finset (Point × Point))
    (positive : ∀ test ∈ tests, 0 < test.1 ∧ test.1 < order)
    (testsCap : tests.card ≤ callsPerTrial)
    (priorCap : prior.card ≤ allocatedTrials * callsPerTrial)
    (safe : Nat) (safeCap : safe ≤ 264) :
    (order - 1) * idealTotalMass safe ≤
      4097 * (((order - 1) - (collisions tests prior inputPair).card) *
        idealSuccessMass safe) := by
  have collisionCap := source_shape_collision_cap tests prior
    positive testsCap priorCap
  have room : 4097 * (collisions tests prior inputPair).card ≤ order - 1 :=
    (Nat.mul_le_mul_left 4097 collisionCap).trans
      all_history_collision_room
  exact weighted_fresh_success (order - 1)
    (collisions tests prior inputPair).card
    (idealTotalMass safe) (idealSuccessMass safe)
    room (ideal_fraction_at_least_one_in_4096 safe safeCap)

theorem conditional_4097_budget :
    Cryptopals.Reliability.MeetsUnionBound 123 4096 4097
      Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage 128 := by
  unfold Cryptopals.Reliability.MeetsUnionBound
    Cryptopals.Fault66RebudgetedFullWidth.attemptsPerStage
  have chunk : 5 * 4096 ^ 1024 ≤ 4 * 4097 ^ 1024 := by
    decide +kernel
  have repeated := Nat.pow_le_pow_left chunk 420
  have factors :
      5 ^ 420 * 4096 ^ (1024 * 420) ≤
        4 ^ 420 * 4097 ^ (1024 * 420) := by
    calc
      5 ^ 420 * 4096 ^ (1024 * 420) =
          (5 * 4096 ^ 1024) ^ 420 := by rw [Nat.mul_pow, Nat.pow_mul]
      _ ≤ (4 * 4097 ^ 1024) ^ 420 := repeated
      _ = 4 ^ 420 * 4097 ^ (1024 * 420) := by
        rw [Nat.mul_pow, Nat.pow_mul]
  have allocation : 123 * 2 ^ 128 * 4 ^ 420 ≤ 5 ^ 420 := by
    decide +kernel
  have scaled :
      (123 * 4096 ^ (1024 * 420) * 2 ^ 128) * 4 ^ 420 ≤
        4097 ^ (1024 * 420) * 4 ^ 420 := by
    calc
      (123 * 4096 ^ (1024 * 420) * 2 ^ 128) * 4 ^ 420 =
          (123 * 2 ^ 128 * 4 ^ 420) * 4096 ^ (1024 * 420) := by ring
      _ ≤ 5 ^ 420 * 4096 ^ (1024 * 420) :=
        Nat.mul_le_mul_right _ allocation
      _ ≤ 4 ^ 420 * 4097 ^ (1024 * 420) := factors
      _ = 4097 ^ (1024 * 420) * 4 ^ 420 := by ring
  exact le_of_mul_le_mul_right scaled (by positivity)

end Cryptopals.Fault66AdaptiveHazardBudget
