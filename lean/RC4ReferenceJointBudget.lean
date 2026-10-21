import RC4AffinityJoint

/-! A finite joint-calibration/attack budget. The reference histogram must
    remain a random input to the procedure for this theorem to apply; a
    published fixed table cannot be substituted after conditioning on it. -/
namespace Cryptopals.RC4ReferenceJointBudget

open Cryptopals.RC4AffinityJoint

theorem event_mass_le_one {Ω : Type*} [Fintype Ω]
    (mass : Ω → ℝ) (nonnegative : ∀ outcome, 0 ≤ mass outcome)
    (normalized : ∑ outcome : Ω, mass outcome = 1)
    (event : Ω → Prop) :
    eventMass mass event ≤ 1 := by
  classical
  calc
    eventMass mass event ≤ ∑ outcome : Ω, mass outcome := by
      unfold eventMass
      apply Finset.sum_le_sum
      intro outcome _
      split_ifs <;> simp [nonnegative outcome]
    _ = 1 := normalized

theorem product_event_mass {Reference Attack : Type*}
    [Fintype Reference] [Fintype Attack]
    (referenceMass : Reference → ℝ) (attackMass : Attack → ℝ)
    (failure : Reference → Attack → Prop) :
    eventMass (fun pair : Reference × Attack =>
        referenceMass pair.1 * attackMass pair.2)
      (fun pair => failure pair.1 pair.2) =
      ∑ reference : Reference,
        referenceMass reference *
          eventMass attackMass (failure reference) := by
  classical
  unfold eventMass
  rw [Fintype.sum_prod_type]
  apply Finset.sum_congr rfl
  intro reference _
  rw [Finset.mul_sum]
  apply Finset.sum_congr rfl
  intro attack _
  by_cases h : failure reference attack <;> simp [h]

/-- Under independent reference/attack draws, calibration failure and the
    uniform conditional attack tail add. Both wrong answers and exhaustion
    may be included in `failure`. This theorem deliberately says nothing
    about whether the historical published table was an IID draw. -/
theorem joint_failure_le_sum {Reference Attack : Type*}
    [Fintype Reference] [Fintype Attack]
    (referenceMass : Reference → ℝ) (attackMass : Attack → ℝ)
    (good : Reference → Prop) (failure : Reference → Attack → Prop)
    (reference_nonnegative : ∀ reference, 0 ≤ referenceMass reference)
    (attack_nonnegative : ∀ attack, 0 ≤ attackMass attack)
    (reference_normalized : ∑ reference : Reference, referenceMass reference = 1)
    (attack_normalized : ∑ attack : Attack, attackMass attack = 1)
    (reference_bad_bound :
      eventMass referenceMass (fun reference => ¬ good reference) ≤
        referenceAllowance)
    (attack_good_bound : ∀ reference, good reference →
      eventMass attackMass (failure reference) ≤ attackAllowance)
    (attack_allowance_nonnegative : 0 ≤ attackAllowance) :
    eventMass (fun pair : Reference × Attack =>
        referenceMass pair.1 * attackMass pair.2)
      (fun pair => failure pair.1 pair.2) ≤
      referenceAllowance + attackAllowance := by
  classical
  rw [product_event_mass]
  have each (reference : Reference) :
      referenceMass reference * eventMass attackMass (failure reference) ≤
        attackAllowance * referenceMass reference +
          (if good reference then 0 else referenceMass reference) := by
    by_cases h : good reference
    · simp only [h, ↓reduceIte, add_zero]
      nlinarith [attack_good_bound reference h,
        reference_nonnegative reference]
    · simp only [h, ↓reduceIte]
      have upper := event_mass_le_one attackMass attack_nonnegative
        attack_normalized (failure reference)
      nlinarith [reference_nonnegative reference,
        mul_nonneg attack_allowance_nonnegative
          (reference_nonnegative reference)]
  calc
    (∑ reference : Reference,
        referenceMass reference *
          eventMass attackMass (failure reference)) ≤
        ∑ reference : Reference,
          (attackAllowance * referenceMass reference +
            if good reference then 0 else referenceMass reference) := by
              apply Finset.sum_le_sum
              intro reference _
              exact each reference
    _ = attackAllowance +
          eventMass referenceMass (fun reference => ¬ good reference) := by
            simp only [Finset.sum_add_distrib, ← Finset.mul_sum,
              reference_normalized, mul_one, eventMass]
            congr 1
            apply Finset.sum_congr rfl
            intro reference _
            by_cases h : good reference <;> simp [h]
    _ ≤ referenceAllowance + attackAllowance := by
      linarith

/-- Selective calibration only promises soundness when an observable guard
    accepts. A rejected reference is not counted as a wrong accepted answer;
    its exhaustion probability must be bounded separately. -/
theorem accepted_failure_le_sum {Reference Attack : Type*}
    [Fintype Reference] [Fintype Attack]
    (referenceMass : Reference → ℝ) (attackMass : Attack → ℝ)
    (accept good : Reference → Prop)
    (failure : Reference → Attack → Prop)
    (reference_nonnegative : ∀ reference, 0 ≤ referenceMass reference)
    (attack_nonnegative : ∀ attack, 0 ≤ attackMass attack)
    (reference_normalized : ∑ reference : Reference,
      referenceMass reference = 1)
    (attack_normalized : ∑ attack : Attack, attackMass attack = 1)
    (false_acceptance_bound :
      eventMass referenceMass (fun reference =>
        accept reference ∧ ¬ good reference) ≤ referenceAllowance)
    (attack_good_bound : ∀ reference,
      accept reference → good reference →
        eventMass attackMass (failure reference) ≤ attackAllowance)
    (attack_allowance_nonnegative : 0 ≤ attackAllowance) :
    eventMass (fun pair : Reference × Attack =>
        referenceMass pair.1 * attackMass pair.2)
      (fun pair => accept pair.1 ∧ failure pair.1 pair.2) ≤
      referenceAllowance + attackAllowance := by
  let safe : Reference → Prop := fun reference =>
    ¬ accept reference ∨ good reference
  have bad_safe :
      eventMass referenceMass (fun reference => ¬ safe reference) ≤
        referenceAllowance := by
    have equal : (fun reference => ¬ safe reference) =
        (fun reference => accept reference ∧ ¬ good reference) := by
      funext reference
      simp [safe, not_or]
    rw [equal]
    exact false_acceptance_bound
  have attack_safe (reference : Reference) (hsafe : safe reference) :
      eventMass attackMass (fun attack =>
        accept reference ∧ failure reference attack) ≤
          attackAllowance := by
    rcases hsafe with rejected | good_reference
    · have empty : eventMass attackMass (fun attack =>
          accept reference ∧ failure reference attack) = 0 := by
        simp [rejected, eventMass]
      rw [empty]
      exact attack_allowance_nonnegative
    · by_cases accepted : accept reference
      · exact (event_mass_mono attackMass attack_nonnegative _ _
          (by intro attack h; exact h.2)).trans
          (attack_good_bound reference accepted good_reference)
      · have empty : eventMass attackMass (fun attack =>
            accept reference ∧ failure reference attack) = 0 := by
          simp [accepted, eventMass]
        rw [empty]
        exact attack_allowance_nonnegative
  exact joint_failure_le_sum referenceMass attackMass safe
    (fun reference attack => accept reference ∧ failure reference attack)
    reference_nonnegative attack_nonnegative
    reference_normalized attack_normalized bad_safe attack_safe
    attack_allowance_nonnegative

/-- Exact partition of total failure into rejected references and failures
    after acceptance. In particular, rejection cannot be omitted from an
    end-to-end security budget. -/
theorem rejected_or_failure_partition {Reference Attack : Type*}
    [Fintype Reference] [Fintype Attack]
    (referenceMass : Reference → ℝ) (attackMass : Attack → ℝ)
    (accept : Reference → Prop)
    (failure : Reference → Attack → Prop)
    (attack_normalized : ∑ attack : Attack, attackMass attack = 1) :
    eventMass (fun pair : Reference × Attack =>
        referenceMass pair.1 * attackMass pair.2)
      (fun pair => ¬accept pair.1 ∨ failure pair.1 pair.2) =
    eventMass referenceMass (fun reference => ¬accept reference) +
      eventMass (fun pair : Reference × Attack =>
        referenceMass pair.1 * attackMass pair.2)
        (fun pair => accept pair.1 ∧ failure pair.1 pair.2) := by
  classical
  simp only [eventMass, Fintype.sum_prod_type]
  rw [← Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro reference _
  by_cases accepted : accept reference
  · simp [accepted]
  · simp [accepted, ← Finset.mul_sum, attack_normalized]

end Cryptopals.RC4ReferenceJointBudget
