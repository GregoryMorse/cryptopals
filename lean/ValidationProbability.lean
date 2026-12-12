import RC4ReferenceJointBudget

/-! Finite probability accounting for an independent validation experiment.
The population proposition H is fixed. A pass is a random event, even when
the population is fixed. All conditional ratios below require positive mass. -/

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.ValidationProbability

open RC4AffinityJoint RC4ReferenceJointBudget

noncomputable section

variable {E R : Type*} [Fintype E] [Fintype R]
    (e : E → ℝ) (r : R → ℝ) (pass : E → Prop) (fail : R → Prop)

def joint : ℝ :=
  eventMass (fun x : E × R => e x.1 * r x.2)
    (fun x => pass x.1 ∧ fail x.2)

def stoppedFailure : ℝ :=
  eventMass (fun x : E × R => e x.1 * r x.2)
    (fun x => ¬pass x.1 ∨ fail x.2)

theorem product_joint :
    joint e r pass fail = eventMass e pass * eventMass r fail := by
  classical
  unfold joint eventMass
  rw [Fintype.sum_prod_type, Finset.sum_mul]
  apply Finset.sum_congr rfl
  intro x _
  by_cases hx : pass x
  · simp [hx, Finset.mul_sum]
  · simp [hx]

theorem failure_given_pass (positive : 0 < eventMass e pass) :
    joint e r pass fail / eventMass e pass = eventMass r fail := by
  rw [product_joint, mul_div_cancel_left₀ _ positive.ne']

theorem stopped_failure_exact
    (normE : ∑ x, e x = 1) (normR : ∑ x, r x = 1) :
    stoppedFailure e r pass fail = 1 - eventMass e pass + joint e r pass fail := by
  classical
  unfold stoppedFailure joint eventMass
  rw [Fintype.sum_prod_type, Fintype.sum_prod_type, ← normE,
    ← Finset.sum_sub_distrib, ← Finset.sum_add_distrib]
  apply Finset.sum_congr rfl
  intro x _
  by_cases hx : pass x
  · simp [hx]
  · simp [hx, ← Finset.mul_sum, normR]

theorem event_nonneg {S : Type*} [Fintype S] (mass : S → ℝ)
    (nonnegative : ∀ x, 0 ≤ mass x) (event : S → Prop) :
    0 ≤ eventMass mass event := by
  classical
  unfold eventMass
  exact Finset.sum_nonneg fun x _ => by split_ifs <;> simp [nonnegative x]

/-- A false-certification test bounds the mass of passes in a population
where H fails. Only a *population pass rate* above that limit forces H. -/
theorem pass_rate_forces_hypothesis (H : Prop) (ε : ℝ)
    (falsePass : ¬ H → eventMass e pass ≤ ε)
    (rate : ε < eventMass e pass) : H := by
  by_contra bad
  exact (not_le.mpr rate) (falsePass bad)

/-- The two alternatives concern a fixed population, so the joint bound
is their maximum. There is no need to add the two error budgets. -/
theorem joint_maximum (nonnegE : ∀ x, 0 ≤ e x) (nonnegR : ∀ x, 0 ≤ r x)
    (normE : ∑ x, e x = 1) (normR : ∑ x, r x = 1)
    (H : Prop) (α β : ℝ) (falsePass : ¬ H → eventMass e pass ≤ α)
    (goodRun : H → eventMass r fail ≤ β) :
    joint e r pass fail ≤ max α β := by
  rw [product_joint]
  by_cases h : H
  · exact (mul_le_of_le_one_left (event_nonneg r nonnegR fail)
      (event_mass_le_one e nonnegE normE pass)).trans
        ((goodRun h).trans (le_max_right _ _))
  · exact (mul_le_of_le_one_right (event_nonneg e nonnegE pass)
      (event_mass_le_one r nonnegR normR fail)).trans
        ((falsePass h).trans (le_max_left _ _))

theorem joint_130_tripled (nonnegE : ∀ x, 0 ≤ e x) (nonnegR : ∀ x, 0 ≤ r x)
    (normE : ∑ x, e x = 1) (normR : ∑ x, r x = 1)
    (H : Prop) (falsePass : ¬ H → eventMass e pass ≤ (1/2 : ℝ)^130)
    (goodRun : H → eventMass r fail ≤ 3*(1/2 : ℝ)^130) :
    joint e r pass fail ≤ 3*(1/2 : ℝ)^130 := by
  exact (joint_maximum e r pass fail nonnegE nonnegR normE normR H _ _
    falsePass goodRun).trans (max_le (by norm_num) le_rfl)

/-- Once refusal counts as failure, a low pass rate forces a large loss. -/
theorem stopped_lower_bound
    (nonnegE : ∀ x, 0 ≤ e x) (nonnegR : ∀ x, 0 ≤ r x)
    (normE : ∑ x, e x = 1) (normR : ∑ x, r x = 1)
    (H : Prop) (ε : ℝ) (falsePass : ¬ H → eventMass e pass ≤ ε) (bad : ¬ H) :
    1 - ε ≤ stoppedFailure e r pass fail := by
  rw [stopped_failure_exact e r pass fail normE normR, product_joint]
  exact le_add_of_le_of_nonneg (sub_le_sub_left (falsePass bad) _)
    (mul_nonneg (event_nonneg e nonnegE pass) (event_nonneg r nonnegR fail))

/-- Exact rejection allowance when rejection and later failure both count. -/
theorem stopped_iff (normE : ∑ x, e x = 1) (normR : ∑ x, r x = 1)
    (possibleSuccess : eventMass r fail < 1) (target : ℝ) :
    stoppedFailure e r pass fail ≤ target ↔
      1 - eventMass e pass ≤ (target - eventMass r fail) / (1 - eventMass r fail) := by
  rw [stopped_failure_exact e r pass fail normE normR, product_joint,
    le_div_iff₀ (sub_pos.mpr possibleSuccess)]
  constructor <;> intro bound <;> linarith

/-- A sufficient validation-rejection budget at the operational target.
It is an additional premise about a separate, optional preliminary test. -/
theorem stopped_128 (normE : ∑ x, e x = 1) (normR : ∑ x, r x = 1)
    (nonnegE : ∀ x, 0 ≤ e x)
    (reject : 1 - eventMass e pass ≤ (1/2 : ℝ)^130 / (1 - 3*(1/2 : ℝ)^130))
    (run : eventMass r fail ≤ 3*(1/2 : ℝ)^130) :
    stoppedFailure e r pass fail ≤ (1/2 : ℝ)^128 := by
  rw [stopped_failure_exact e r pass fail normE normR, product_joint]
  have h := (le_div_iff₀ (by norm_num : (0 : ℝ) < 1 - 3*(1/2 : ℝ)^130)).mp reject
  have bound := mul_le_mul_of_nonneg_left run (event_nonneg e nonnegE pass)
  linarith

/-- A whole-result claim that also charges the optional test forces H.
This implication concerns the law of the experiment, never a single pass. -/
theorem stopped_128_requires_hypothesis
    (nonnegE : ∀ x, 0 ≤ e x) (nonnegR : ∀ x, 0 ≤ r x)
    (normE : ∑ x, e x = 1) (normR : ∑ x, r x = 1)
    (H : Prop) (falsePass : ¬ H → eventMass e pass ≤ (1/2 : ℝ)^130)
    (total : stoppedFailure e r pass fail ≤ (1/2 : ℝ)^128) : H := by
  by_contra bad
  have lower := stopped_lower_bound e r pass fail nonnegE nonnegR normE normR
    H _ falsePass bad
  have impossible := lower.trans total
  norm_num at impossible

/-- At the worst permitted run probability the rejection allowance is exact. -/
theorem rejection_threshold_iff
    (normE : ∑ x, e x = 1) (normR : ∑ x, r x = 1)
    (run : eventMass r fail = 3*(1/2 : ℝ)^130) :
    stoppedFailure e r pass fail ≤ (1/2 : ℝ)^128 ↔
      1 - eventMass e pass ≤ (1/2 : ℝ)^130 / (1 - 3*(1/2 : ℝ)^130) := by
  have success : eventMass r fail < 1 := by rw [run]; norm_num
  rw [stopped_iff e r pass fail normE normR success, run]
  norm_num

/-- A two-point validation law and a one-point run. The pass mass is tiny
and positive, and every run fails. Even independent trials admit this example. -/
theorem rare_pass_witness :
    ∃ (e : Bool → ℝ) (r : Unit → ℝ) (pass : Bool → Prop) (fail : Unit → Prop),
      (∀ x, 0 ≤ e x) ∧ (∀ x, 0 ≤ r x) ∧
      (∑ x, e x) = 1 ∧ (∑ x, r x) = 1 ∧
      0 < eventMass e pass ∧ eventMass e pass = (1/2 : ℝ)^130 ∧
      joint e r pass fail = (1/2 : ℝ)^130 ∧
      joint e r pass fail / eventMass e pass = 1 ∧
      stoppedFailure e r pass fail = 1 := by
  let e : Bool → ℝ := fun b => if b then (1/2 : ℝ)^130 else 1 - (1/2 : ℝ)^130
  let r : Unit → ℝ := fun _ => 1
  let pass : Bool → Prop := fun b => b = true
  let fail : Unit → Prop := fun _ => True
  have normE : ∑ x, e x = 1 := by norm_num [e, Fintype.sum_bool]
  have normR : ∑ x, r x = 1 := by simp [r]
  have accept : eventMass e pass = (1/2 : ℝ)^130 := by
    classical
    simp [eventMass, e, pass]
  have failure : eventMass r fail = 1 := by
    classical
    simp [eventMass, r, fail]
  have positive : 0 < eventMass e pass := by rw [accept]; norm_num
  refine ⟨e, r, pass, fail, ?_, ?_, normE, normR, positive, accept, ?_, ?_, ?_⟩
  · intro b
    cases b <;> norm_num [e]
  · intro x
    simp [r]
  · rw [product_joint, accept, failure, mul_one]
  · rw [failure_given_pass e r pass fail positive, failure]
  · rw [stopped_failure_exact e r pass fail normE normR, product_joint, failure,
      mul_one, sub_add_cancel]

end
end Cryptopals.ValidationProbability
