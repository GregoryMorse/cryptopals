import PaddingTargetPrefixFinite47
import CollisionUniformCounting
import Mathlib.Algebra.BigOperators.Ring.Finset

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PaddingTargetedJoint47

open PaddingIntervals Cryptopals.PaddingSeparationCount
open Cryptopals.FiniteCandidateTargetedReadout
open Cryptopals.PaddingTargetPrefixFinite47

noncomputable def targetSurvivorEvent (actual b : Int) (population : Nat)
    (inverses : Fin population → Int)
    (candidates : Finset (Fin population)) :
    Finset (Fin (targetedTrials candidates.card) → Fin b.toNat) := by
  classical
  exact Finset.univ.filter (fun draws => ∃ rival ∈ candidates,
    (rival.val : Int) ≠ actual ∧ ∀ index,
      draws index ∉ rejectingTargets
        ((actual * inverses rival) % (population : Int)) (population : Int) b)

/-- A joint finite-source count for all wrong candidates on one shared stream.
    Coordinates are independent by construction of the uniform function space. -/
theorem target_survivor_joint_count (actual b : Int) (population : Nat)
    (inverses : Fin population → Int)
    (candidates : Finset (Fin population))
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (actualCanonical : 0 ≤ actual ∧ actual < (population : Int))
    (inverseLaws : ∀ rival ∈ candidates,
      ((rival.val : Int) * inverses rival) % (population : Int) = 1) :
    (targetSurvivorEvent actual b population inverses candidates).card *
      2 ^ 129 ≤ b.toNat ^ targetedTrials candidates.card := by
  classical
  let trials := targetedTrials candidates.card
  let events := max 1 candidates.card
  let fiber := fun rival : Fin population =>
    (Finset.univ : Finset (Fin trials → Fin b.toNat)).filter
      (fun draws => (rival.val : Int) ≠ actual ∧ ∀ index,
        draws index ∉ rejectingTargets
          ((actual * inverses rival) % (population : Int)) (population : Int) b)
  have positiveEvents : 0 < events := by dsimp [events]; omega
  have candidateCount : candidates.card ≤ events := by dsimp [events]; omega
  have covered : targetSurvivorEvent actual b population inverses candidates ⊆
      candidates.biUnion fiber := by
    intro draws member
    obtain ⟨rival, inCandidates, different, survives⟩ :=
      (Finset.mem_filter.mp member).2
    exact Finset.mem_biUnion.mpr ⟨rival, inCandidates,
      Finset.mem_filter.mpr ⟨Finset.mem_univ _, different, survives⟩⟩
  have each : ∀ rival ∈ candidates,
      events * ((fiber rival).card * 2 ^ 129) ≤ b.toNat ^ trials := by
    intro rival inCandidates
    by_cases same : (rival.val : Int) = actual
    · simp only [fiber, same, ne_eq, not_true_eq_false, false_and,
        Finset.filter_false, Finset.card_empty, Nat.zero_mul, Nat.mul_zero,
        Nat.zero_le]
    · let ratio := (actual * inverses rival) % (population : Int)
      let good := rejectingTargets ratio (population : Int) b
      have count := targeted_per_candidate_allocation actual
        (rival.val : Int) (inverses rival) (population : Int) b
        candidates.card largeB even wide actualCanonical
        ⟨by omega, by have below := rival.isLt; omega⟩
        (by omega) (inverseLaws rival inCandidates)
      have goodCard := rejecting_targets_card ratio (population : Int) b (by omega)
      have partition := overlap_rejected_partition ratio (population : Int) b
      have bad : b.toNat - good.card =
          (overlap ratio (population : Int) b).length := by
        dsimp [good]
        omega
      have fiberCard : (fiber rival).card = (b.toNat - good.card) ^ trials := by
        simp only [fiber, same, ne_eq, not_false_eq_true, true_and]
        rw [← Fintype.card_subtype]
        exact CollisionUniformCounting.avoidance_count b.toNat trials good
      rw [fiberCard, bad]
      simpa only [events, trials, ratio, Nat.mul_assoc] using count
  have sumScaled : events *
      ((∑ rival ∈ candidates, (fiber rival).card) * 2 ^ 129) ≤
        events * (b.toNat ^ trials) := by
    calc
      _ = ∑ rival ∈ candidates, events * ((fiber rival).card * 2 ^ 129) := by
        rw [Finset.sum_mul, Finset.mul_sum]
      _ ≤ ∑ _rival ∈ candidates, b.toNat ^ trials :=
        Finset.sum_le_sum (fun rival member => each rival member)
      _ = candidates.card * (b.toNat ^ trials) := by simp
      _ ≤ events * (b.toNat ^ trials) :=
        Nat.mul_le_mul_right _ candidateCount
  have sumBound : (∑ rival ∈ candidates, (fiber rival).card) * 2 ^ 129 ≤
      b.toNat ^ trials := Nat.le_of_mul_le_mul_left sumScaled positiveEvents
  have unionCount :
      (targetSurvivorEvent actual b population inverses candidates).card ≤
        ∑ rival ∈ candidates, (fiber rival).card :=
    (Finset.card_le_card covered).trans Finset.card_biUnion_le
  exact (Nat.mul_le_mul_right (2 ^ 129) unionCount).trans sumBound

theorem wrong_survival_mem_event (actual b : Int) (population : Nat)
    (inverses : Fin population → Int)
    (candidates : Finset (Fin population))
    (draws : Fin (targetedTrials candidates.card) → Fin b.toNat)
    (rival : Fin population) (positive : 0 ≤ b)
    (inCandidates : rival ∈ candidates)
    (different : (rival.val : Int) ≠ actual)
    (allAccepted : ∀ index, PrefixAccepted
      (actual * targetedQuery (inverses rival) (targetValue b (draws index))
        (population : Int)) (population : Int) b) :
    draws ∈ targetSurvivorEvent actual b population inverses candidates := by
  classical
  apply Finset.mem_filter.mpr
  refine ⟨Finset.mem_univ _, rival, inCandidates, different, ?_⟩
  intro index rejected
  have rejection := (Finset.mem_filter.mp rejected).2
  have bounds := target_value_bounds b (draws index) positive
  have rejectedValue : targetValue b (draws index) ∈ rejectedValues
      ((actual * inverses rival) % (population : Int)) (population : Int) b :=
    (rejected_mem _ _ _ _).mpr ⟨bounds.1, bounds.2, rejection⟩
  exact (wrong_candidate_rejects_target actual (inverses rival)
    (targetValue b (draws index)) (population : Int) b rejectedValue)
      (allAccepted index)

theorem true_candidate_accepts (b : Int) (population : Nat)
    (inverses : Fin population → Int)
    (candidates : Finset (Fin population))
    (draws : Fin (targetedTrials candidates.card) → Fin b.toNat)
    (actual : Fin population) (largeB : 2 ≤ b)
    (wide : 6 * b ≤ (population : Int))
    (inverseLaw : ((actual.val : Int) * inverses actual) %
      (population : Int) = 1) (index : Fin (targetedTrials candidates.card)) :
    PrefixAccepted ((actual.val : Int) *
      targetedQuery (inverses actual) (targetValue b (draws index))
        (population : Int)) (population : Int) b :=
  candidate_accepts_target (actual.val : Int) (inverses actual)
    (targetValue b (draws index)) (population : Int) b wide
    (target_value_bounds b (draws index) (by omega)) inverseLaw

theorem outside_event_identifies (actual b : Int) (population : Nat)
    (inverses : Fin population → Int)
    (candidates : Finset (Fin population))
    (draws : Fin (targetedTrials candidates.card) → Fin b.toNat)
    (rival : Fin population) (positive : 0 ≤ b)
    (inCandidates : rival ∈ candidates)
    (goodSource : draws ∉ targetSurvivorEvent actual b population inverses candidates)
    (allAccepted : ∀ index, PrefixAccepted
      (actual * targetedQuery (inverses rival) (targetValue b (draws index))
        (population : Int)) (population : Int) b) :
    (rival.val : Int) = actual := by
  by_contra different
  exact goodSource (wrong_survival_mem_event actual b population inverses
    candidates draws rival positive inCandidates different allAccepted)

noncomputable def observedSurvivors (b : Int) (population : Nat)
    (actual : Fin population) (inverses : Fin population → Int)
    (candidates : Finset (Fin population))
    (draws : Fin (targetedTrials candidates.card) → Fin b.toNat) :
    Finset (Fin population) := by
  classical
  exact candidates.filter (fun rival => ∀ index, PrefixAccepted
    ((actual.val : Int) * targetedQuery (inverses rival)
      (targetValue b (draws index)) (population : Int)) (population : Int) b)

theorem outside_event_unique (b : Int) (population : Nat)
    (actual : Fin population) (inverses : Fin population → Int)
    (candidates : Finset (Fin population))
    (draws : Fin (targetedTrials candidates.card) → Fin b.toNat)
    (largeB : 2 ≤ b) (wide : 6 * b ≤ (population : Int))
    (actualMember : actual ∈ candidates)
    (actualInverse : ((actual.val : Int) * inverses actual) %
      (population : Int) = 1)
    (goodSource : draws ∉ targetSurvivorEvent (actual.val : Int) b
      population inverses candidates) :
    observedSurvivors b population actual inverses candidates draws =
      {actual} := by
  classical
  apply Finset.Subset.antisymm
  · intro rival member
    have inCandidates := (Finset.mem_filter.mp member).1
    have accepted := (Finset.mem_filter.mp member).2
    have equal := outside_event_identifies (actual.val : Int) b population
      inverses candidates draws rival (by omega) inCandidates goodSource accepted
    apply Finset.mem_singleton.mpr
    apply Fin.ext
    omega
  · intro rival member
    have same := Finset.mem_singleton.mp member
    subst rival
    apply Finset.mem_filter.mpr
    refine ⟨actualMember, ?_⟩
    intro index
    exact true_candidate_accepts b population inverses candidates draws
      actual largeB wide actualInverse index

noncomputable def terminalFailure (b : Int) (population : Nat)
    (actual : Fin population) (inverses : Fin population → Int)
    (candidates : Finset (Fin population)) :
    Finset (Fin (targetedTrials candidates.card) → Fin b.toNat) := by
  classical
  exact Finset.univ.filter (fun draws =>
    observedSurvivors b population actual inverses candidates draws ≠ {actual})

/-- Wrong or missing terminal readout, including the no-result event. -/
theorem terminal_failure_count_129 (b : Int) (population : Nat)
    (actual : Fin population) (inverses : Fin population → Int)
    (candidates : Finset (Fin population))
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (actualMember : actual ∈ candidates)
    (inverseLaws : ∀ rival ∈ candidates,
      ((rival.val : Int) * inverses rival) % (population : Int) = 1) :
    (terminalFailure b population actual inverses candidates).card *
      2 ^ 129 ≤ b.toNat ^ targetedTrials candidates.card := by
  classical
  have subset : terminalFailure b population actual inverses candidates ⊆
      targetSurvivorEvent (actual.val : Int) b population inverses
        candidates := by
    intro draws member
    by_contra goodSource
    have unique := outside_event_unique b population actual inverses
      candidates draws largeB wide actualMember (inverseLaws actual actualMember)
      goodSource
    exact (Finset.mem_filter.mp member).2 unique
  calc
    _ ≤ (targetSurvivorEvent (actual.val : Int) b population inverses
        candidates).card * 2 ^ 129 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card subset)
    _ ≤ _ := target_survivor_joint_count (actual.val : Int) b population
      inverses candidates largeB even wide
      ⟨by omega, by have below := actual.isLt; omega⟩ inverseLaws

end Cryptopals.PaddingTargetedJoint47
