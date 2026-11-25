import PaddingSharedMaskAggregation47

set_option autoImplicit false
set_option maxHeartbeats 1000000

namespace Cryptopals.PaddingSharedJoint47

open PaddingSharedSamplerTail47 PaddingSharedMaskAggregation47

noncomputable def rivalSurvivors {R : Type} (bound space trials base : Nat)
    (rivals : Finset R) (good : R → Finset (Fin bound)) :
    Finset (SharedBlocks space trials) := by
  classical
  exact rivals.biUnion (fun rival =>
    survivorAcrossMasks bound space trials base (good rival))

/-- The candidate-count allocation pays for every rival in one shared source. -/
theorem rival_survivors_budget {R : Type} (bound space trials base events : Nat)
    (rivals : Finset R) (good : R → Finset (Fin bound))
    (within : bound ≤ space) (positive : 0 < bound)
    (positiveEvents : 0 < events) (rivalCount : rivals.card ≤ events)
    (baseBudget : ∀ rival ∈ rivals,
      events * (bound - (good rival).card) ^ base * 2 ^ 129 ≤ bound ^ base) :
    (rivalSurvivors bound space trials base rivals good).card * 2 ^ 129 ≤
      Fintype.card (SharedBlocks space trials) := by
  classical
  let source := Fintype.card (SharedBlocks space trials)
  let fiber := fun rival => survivorAcrossMasks bound space trials base (good rival)
  have each : ∀ rival ∈ rivals,
      events * (fiber rival).card * 2 ^ 129 ≤ source := by
    intro rival member
    exact survivor_across_masks_budget bound space trials base events
      (good rival) within positive (baseBudget rival member)
  have sumScaled :
      events * (∑ rival ∈ rivals, (fiber rival).card) * 2 ^ 129 ≤
        events * source := by
    calc
      _ = ∑ rival ∈ rivals, events * (fiber rival).card * 2 ^ 129 := by
        simp only [Finset.mul_sum, Finset.sum_mul]
      _ ≤ ∑ _rival ∈ rivals, source :=
        Finset.sum_le_sum (fun rival member => each rival member)
      _ = rivals.card * source := by simp
      _ ≤ events * source := Nat.mul_le_mul_right _ rivalCount
  have sumBound :
      (∑ rival ∈ rivals, (fiber rival).card) * 2 ^ 129 ≤ source := by
    have scaled' : events *
        ((∑ rival ∈ rivals, (fiber rival).card) * 2 ^ 129) ≤
          events * source := by
      simpa only [Nat.mul_assoc] using sumScaled
    exact Nat.le_of_mul_le_mul_left scaled' positiveEvents
  have covered :
      (rivalSurvivors bound space trials base rivals good).card ≤
        ∑ rival ∈ rivals, (fiber rival).card := Finset.card_biUnion_le
  exact (Nat.mul_le_mul_right _ covered).trans sumBound

theorem shared_source_card (space trials : Nat) :
    Fintype.card (SharedBlocks space trials) = space ^ (6 * trials) := by
  simp only [SharedBlocks, UniformBelowProduct.Tables, Fintype.card_fun,
    Fintype.card_fin]
  rw [← pow_mul]
  congr 1
  omega

noncomputable def jointBad {R : Type} (bound space trials base : Nat)
    (rivals : Finset R) (good : R → Finset (Fin bound)) :
    Finset (SharedBlocks space trials) :=
  manyFailed bound space trials ∪ rivalSurvivors bound space trials base rivals good

/-- Counting the shared-source exhaustion event and all rival-survival events
separately at 2^-129 yields a joint finite-source 2^-128 bound. -/
theorem joint_bad_budget {R : Type} (bound space trials base events : Nat)
    (rivals : Finset R) (good : R → Finset (Fin bound))
    (within : bound ≤ space) (half : space ≤ 2 * bound)
    (positive : 0 < bound) (enoughTrials : 129 ≤ trials)
    (positiveEvents : 0 < events) (rivalCount : rivals.card ≤ events)
    (baseBudget : ∀ rival ∈ rivals,
      events * (bound - (good rival).card) ^ base * 2 ^ 129 ≤ bound ^ base) :
    (jointBad bound space trials base rivals good).card * 2 ^ 128 ≤
      Fintype.card (SharedBlocks space trials) := by
  have exhausted : (manyFailed bound space trials).card * 2 ^ 129 ≤
      Fintype.card (SharedBlocks space trials) := by
    rw [shared_source_card]
    exact many_failed_count_129 bound space trials within half enoughTrials
  have survived := rival_survivors_budget bound space trials base events
    rivals good within positive positiveEvents rivalCount baseBudget
  have counted :
      (jointBad bound space trials base rivals good).card ≤
        (manyFailed bound space trials).card +
          (rivalSurvivors bound space trials base rivals good).card :=
    Finset.card_union_le _ _
  have sumBound :
      ((manyFailed bound space trials).card +
        (rivalSurvivors bound space trials base rivals good).card) * 2 ^ 129 ≤
          2 * Fintype.card (SharedBlocks space trials) := by
    calc
      _ = (manyFailed bound space trials).card * 2 ^ 129 +
          (rivalSurvivors bound space trials base rivals good).card * 2 ^ 129 := by
            rw [Nat.add_mul]
      _ ≤ Fintype.card (SharedBlocks space trials) +
          Fintype.card (SharedBlocks space trials) := Nat.add_le_add exhausted survived
      _ = _ := by omega
  have halved :
      ((manyFailed bound space trials).card +
        (rivalSurvivors bound space trials base rivals good).card) * 2 ^ 128 ≤
          Fintype.card (SharedBlocks space trials) := by
    have powStep : 2 ^ 129 = 2 * 2 ^ 128 := by
      rw [pow_succ]
      ac_rfl
    have doubled : 2 * (((manyFailed bound space trials).card +
        (rivalSurvivors bound space trials base rivals good).card) * 2 ^ 128) ≤
        2 * Fintype.card (SharedBlocks space trials) := by
      calc
        _ = ((manyFailed bound space trials).card +
            (rivalSurvivors bound space trials base rivals good).card) * 2 ^ 129 := by
              rw [powStep]
              ac_rfl
        _ ≤ _ := sumBound
    exact Nat.le_of_mul_le_mul_left doubled (by decide)
  exact (Nat.mul_le_mul_right _ counted).trans halved

end Cryptopals.PaddingSharedJoint47
