import GF128HostCertificate63

set_option autoImplicit false

/-! Count the entries inspected by the finite degree-budget precheck.
An accepted list has positive multiplicities and positive factor degrees,
so its scan and subsequent reconstruction are both bounded by the degree. -/
namespace Cryptopals.GF128HostDegreeBudgetWork63

open GF128HostCertificate63

abbrev Word := GF128Bit.Word
abbrev Factors := List (List Word × Nat)

def degreeBudgetWithVisits : Nat → Factors → Bool × Nat
  | remaining, [] => (remaining == 0, 1)
  | remaining, entry :: rest =>
      let degree := entry.1.length - 1
      if decide (0 < entry.2) && decide (0 < degree) &&
          decide (entry.2 ≤ remaining / degree) then
        let later := degreeBudgetWithVisits
          (remaining - entry.2 * degree) rest
        (later.1, later.2 + 1)
      else (false, 1)

theorem degree_budget_with_visits_result (remaining : Nat)
    (factors : Factors) :
    (degreeBudgetWithVisits remaining factors).1 =
      degreeBudget remaining factors := by
  induction factors generalizing remaining with
  | nil => rfl
  | cons entry rest ih =>
      cases h1 : decide (0 < entry.2) <;>
        cases h2 : decide (1 < entry.1.length) <;>
        cases h3 : decide (entry.2 ≤ remaining / (entry.1.length - 1)) <;>
        simp [degreeBudgetWithVisits, degreeBudget, h1, h2, h3, ih]

theorem degree_budget_with_visits_le_length (remaining : Nat)
    (factors : Factors) :
    (degreeBudgetWithVisits remaining factors).2 ≤ factors.length + 1 := by
  induction factors generalizing remaining with
  | nil => rfl
  | cons entry rest ih =>
      simp only [degreeBudgetWithVisits]
      split_ifs
      · have later := ih (remaining - entry.2 * (entry.1.length - 1))
        simp only [List.length_cons]
        omega
      · simp

theorem length_le_reconstruction_multiplications (factors : Factors)
    (positive : ∀ entry ∈ factors, 0 < entry.2) :
    factors.length ≤ reconstructionMultiplications factors := by
  induction factors with
  | nil => rfl
  | cons entry rest ih =>
      have first := positive entry List.mem_cons_self
      have later : ∀ x ∈ rest, 0 < x.2 :=
        fun x member => positive x (List.mem_cons_of_mem _ member)
      have tail := ih later
      simp only [List.length_cons, reconstructionMultiplications]
      omega

theorem accepted_length_le_degree (remaining : Nat) (factors : Factors)
    (accepted : degreeBudget remaining factors = true) :
    factors.length ≤ remaining := by
  have valid := degreeBudget_sound remaining factors accepted
  have length := length_le_reconstruction_multiplications factors
    (fun entry member => (valid.2 entry member).1)
  exact length.trans (degreeBudget_bounds_reconstruction remaining factors accepted)

theorem accepted_visits_le_degree (remaining : Nat) (factors : Factors)
    (accepted : degreeBudget remaining factors = true) :
    (degreeBudgetWithVisits remaining factors).2 ≤ remaining + 1 := by
  have visited := degree_budget_with_visits_le_length remaining factors
  have count := accepted_length_le_degree remaining factors accepted
  omega

def coefficientLengthSum : Factors → Nat
  | [] => 0
  | entry :: rest => entry.1.length + coefficientLengthSum rest

theorem coefficient_length_sum_le_weight_add_length (factors : Factors)
    (valid : ∀ entry ∈ factors, 0 < entry.2 ∧ 1 < entry.1.length) :
    coefficientLengthSum factors ≤ degreeWeight factors + factors.length := by
  induction factors with
  | nil => simp [coefficientLengthSum, degreeWeight]
  | cons entry rest ih =>
      have first := valid entry List.mem_cons_self
      have later : ∀ x ∈ rest, 0 < x.2 ∧ 1 < x.1.length :=
        fun x member => valid x (List.mem_cons_of_mem _ member)
      have tail := ih later
      have oneLe : 1 ≤ entry.2 := by omega
      have degreeLe : entry.1.length - 1 ≤
          entry.2 * (entry.1.length - 1) := by
        calc
          _ = 1 * (entry.1.length - 1) := by simp
          _ ≤ entry.2 * (entry.1.length - 1) :=
            Nat.mul_le_mul_right _ oneLe
      have lengthEq : entry.1.length = entry.1.length - 1 + 1 := by omega
      simp only [coefficientLengthSum, degreeWeight, List.length_cons]
      omega

theorem accepted_coefficient_length_sum_le_degree (remaining : Nat)
    (factors : Factors) (accepted : degreeBudget remaining factors = true) :
    coefficientLengthSum factors ≤ 2 * remaining := by
  have valid := degreeBudget_sound remaining factors accepted
  have lengths := coefficient_length_sum_le_weight_add_length factors valid.2
  have count := accepted_length_le_degree remaining factors accepted
  rw [valid.1] at lengths
  omega

def precheckCellCharge (remaining : Nat) (factors : Factors) : Nat :=
  (degreeBudgetWithVisits remaining factors).2 + coefficientLengthSum factors

theorem accepted_precheck_cell_charge_le_degree (remaining : Nat)
    (factors : Factors) (accepted : degreeBudget remaining factors = true) :
    precheckCellCharge remaining factors ≤ 3 * remaining + 1 := by
  have visited := accepted_visits_le_degree remaining factors accepted
  have lengths := accepted_coefficient_length_sum_le_degree
    remaining factors accepted
  unfold precheckCellCharge
  omega

theorem accepted_visits_and_reconstruction_le_degree (remaining : Nat)
    (factors : Factors) (accepted : degreeBudget remaining factors = true) :
    (degreeBudgetWithVisits remaining factors).2 +
      reconstructionMultiplications factors ≤ 2 * remaining + 1 := by
  have visited := accepted_visits_le_degree remaining factors accepted
  have multiplied := degreeBudget_bounds_reconstruction remaining factors accepted
  omega

theorem accepted_precheck_and_reconstruction_le_degree (remaining : Nat)
    (factors : Factors) (accepted : degreeBudget remaining factors = true) :
    precheckCellCharge remaining factors +
      reconstructionMultiplications factors ≤ 4 * remaining + 1 := by
  have precheck := accepted_precheck_cell_charge_le_degree
    remaining factors accepted
  have multiplied := degreeBudget_bounds_reconstruction remaining factors accepted
  omega

end Cryptopals.GF128HostDegreeBudgetWork63
