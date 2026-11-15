import CollisionReliabilityController

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CollisionRetryProbability

abbrev Sample (population : Nat) :=
  (Fin population → Fin population) × (Fin population → Fin population)

theorem sample_count (population : Nat) : Fintype.card (Sample population) = population ^ (population + population) := by
  simp [Sample, Nat.pow_add]

def tapeRun (population : Nat) (forbidden : Finset (Fin population)) (trials : Nat)
    (tape : Fin trials → Sample population) (index : Nat) :
    CollisionReliabilityController.Report (Fin population × Fin population × Fin population) :=
  if within : index < trials then CollisionReliabilityController.sourceAttempt population forbidden (tape ⟨index, within⟩)
  else ⟨none, 0⟩

theorem tape_retry_failure_iff (population : Nat) (forbidden : Finset (Fin population)) (trials : Nat)
    (tape : Fin trials → Sample population) :
    (CollisionReliabilityController.retry (tapeRun population forbidden trials tape) trials 0).outcome = none ↔
      ∀ index, (CollisionReliabilityController.sourceAttempt population forbidden (tape index)).outcome = none := by
  rw [CollisionReliabilityController.retry_failure_iff]
  constructor
  · intro failed index
    simpa [tapeRun, index.isLt] using failed index.val index.isLt
  · intro failed index within
    simpa [tapeRun, within] using failed ⟨index, within⟩

noncomputable def failingTapeEquiv (population : Nat) (forbidden : Finset (Fin population)) (trials : Nat) :
    {tape : Fin trials → Sample population //
      (CollisionReliabilityController.retry (tapeRun population forbidden trials tape) trials 0).outcome = none} ≃
    (Fin trials → {draw : Sample population //
      (CollisionReliabilityController.sourceAttempt population forbidden draw).outcome = none}) := {
  toFun := fun tape index => ⟨tape.val index, (tape_retry_failure_iff population forbidden trials tape.val).mp tape.property index⟩
  invFun := fun values => ⟨fun index => (values index).val,
    (tape_retry_failure_iff population forbidden trials _).mpr (fun index => (values index).property)⟩
  left_inv := fun _ => rfl
  right_inv := fun _ => rfl }

def attemptFailures (population : Nat) (forbidden : Finset (Fin population)) : Finset (Sample population) :=
  Finset.univ.filter (fun draw => (CollisionReliabilityController.sourceAttempt population forbidden draw).outcome = none)

theorem retry_failure_count (population : Nat) (forbidden : Finset (Fin population)) (trials : Nat) :
    Fintype.card {tape : Fin trials → Sample population //
      (CollisionReliabilityController.retry (tapeRun population forbidden trials tape) trials 0).outcome = none} =
      (attemptFailures population forbidden).card ^ trials := by
  classical
  rw [Fintype.card_congr (failingTapeEquiv population forbidden trials)]
  simp [Fintype.card_subtype, attemptFailures]

theorem attempt_failure_count_rate (population : Nat) (sourceSize : population = 65536)
    (forbidden : Finset (Fin population)) (seenBound : forbidden.card ≤ 511) :
    2 ^ 6 * (attemptFailures population forbidden).card ≤ Fintype.card (Sample population) := by
  have same : attemptFailures population forbidden =
      CollisionSelectionSymmetry.attemptFailure population (CollisionSelectionSymmetry.sourceLists population)
        (CollisionSelectionSymmetry.sourceLists population) (CollisionSearchSchedule.budgets 256 9) forbidden := by
    ext draw
    simp only [attemptFailures, Finset.mem_filter, Finset.mem_univ, true_and,
      CollisionReliabilityController.source_attempt_failure_iff]
  rw [same, sample_count]
  exact CollisionSelectionSymmetry.manual_attempt_rate6 population sourceSize forbidden seenBound

/-- Whole local-retry exhaustion count, including all rejected parents. -/
theorem retry_union_count_bound (population : Nat) (sourceSize : population = 65536)
    (forbidden : Finset (Fin population)) (seenBound : forbidden.card ≤ 511)
    (trials events bits spare : Nat) (enough : bits + spare ≤ 6 * trials) (allocated : events ≤ 2 ^ spare) :
    events * Fintype.card {tape : Fin trials → Sample population //
      (CollisionReliabilityController.retry (tapeRun population forbidden trials tape) trials 0).outcome = none} * 2 ^ bits ≤
      Fintype.card (Fin trials → Sample population) := by
  rw [retry_failure_count]
  simpa only [Fintype.card_fun, Fintype.card_fin] using
    CollisionProbabilityBudget.power_rate_union_budget (Fintype.card (Sample population))
      (attemptFailures population forbidden).card 6 trials events bits spare
      (attempt_failure_count_rate population sourceSize forbidden seenBound) enough allocated

theorem retry_23_local_bound (population : Nat) (sourceSize : population = 65536)
    (forbidden : Finset (Fin population)) (seenBound : forbidden.card ≤ 511) :
    Fintype.card {tape : Fin 23 → Sample population //
      (CollisionReliabilityController.retry (tapeRun population forbidden 23 tape) 23 0).outcome = none} * 2 ^ 138 ≤
      Fintype.card (Fin 23 → Sample population) := by
  simpa using retry_union_count_bound population sourceSize forbidden seenBound 23 1 138 0 (by decide) (by decide)

theorem retry_23_1024_event_bound (population : Nat) (sourceSize : population = 65536)
    (forbidden : Finset (Fin population)) (seenBound : forbidden.card ≤ 511) :
    1024 * Fintype.card {tape : Fin 23 → Sample population //
      (CollisionReliabilityController.retry (tapeRun population forbidden 23 tape) 23 0).outcome = none} * 2 ^ 128 ≤
      Fintype.card (Fin 23 → Sample population) :=
  retry_union_count_bound population sourceSize forbidden seenBound 23 1024 128 10 (by decide) (by decide)

theorem retry_23_probability (population : Nat) (sourceSize : population = 65536)
    (forbidden : Finset (Fin population)) (seenBound : forbidden.card ≤ 511) :
    (Fintype.card {tape : Fin 23 → Sample population //
      (CollisionReliabilityController.retry (tapeRun population forbidden 23 tape) 23 0).outcome = none} : Rat) /
      (Fintype.card (Fin 23 → Sample population) : Rat) ≤ (1 : Rat) / (2 : Rat) ^ 138 := by
  have positive : 0 < Fintype.card (Fin 23 → Sample population) := by
    rw [Fintype.card_fun, Fintype.card_fin, sample_count]
    exact Nat.pow_pos (Nat.pow_pos (by omega))
  have denominator : (0 : Rat) < (Fintype.card (Fin 23 → Sample population) : Rat) := by exact_mod_cast positive
  have security : (0 : Rat) < (2 : Rat) ^ 138 := by exact_mod_cast (Nat.pow_pos (by decide) : 0 < 2 ^ 138)
  apply (div_le_div_iff₀ denominator security).mpr
  simp only [one_mul]
  exact_mod_cast retry_23_local_bound population sourceSize forbidden seenBound

end Cryptopals.CollisionRetryProbability
