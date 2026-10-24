import Solution8_57

set_option autoImplicit false
set_option maxRecDepth 65536

/-! The source trial-divisor scan and its product stopping rule.
Published moduli are inputs; the factor list is computed, not supplied. -/
namespace Cryptopals.SubgroupPlan57

open SubgroupConfinement

def stripPowers (value factor : Nat) : Nat :=
  if _divides : 0 < value ∧ 1 < factor ∧ value % factor = 0 then
    stripPowers (value / factor) factor
  else value
termination_by value
decreasing_by exact Nat.div_lt_self _divides.1 _divides.2.1

def candidateAt (index : Nat) : Nat := if index = 0 then 2 else 2 * index + 1

theorem candidate_initial : candidateAt 0 = 2 := rfl

theorem candidate_successor (index : Nat) :
    (if candidateAt index = 2 then 3 else candidateAt index + 2) = candidateAt (index + 1) := by
  cases index with
  | zero => rfl
  | succ index => simp [candidateAt]; omega

theorem candidate_budget_complete : 65535 < candidateAt 32768 := by decide

theorem candidate_before_budget (index : Nat) (within : index < 32768) :
    candidateAt index ≤ 65535 := by
  unfold candidateAt
  split <;> omega

theorem candidate_counter_safe : candidateAt 32768 < 2^31 := by decide

def trialFrom (limit : Nat) : Nat → Nat → Nat → List Nat
  | 0, _, value => if 1 < value ∧ value ≤ limit then [value] else []
  | fuel + 1, candidate, value =>
      if candidate ≤ limit ∧ candidate * candidate ≤ value then
        let next := if candidate = 2 then 3 else candidate + 2
        if value % candidate = 0 then
          candidate :: trialFrom limit fuel next (stripPowers value candidate)
        else trialFrom limit fuel next value
      else if 1 < value ∧ value ≤ limit then [value] else []

def selectedPrefix (bound : Nat) : List Nat → Nat → List Nat
  | [], _ => []
  | order :: rest, product =>
      if bound < product * order then [order]
      else order :: selectedPrefix bound rest (product * order)

def factorPlan : List Nat :=
  selectedPrefix baseOrder (trialFrom 65535 32768 2 cofactor) 1

theorem trial_result_length (limit fuel candidate value : Nat) :
    (trialFrom limit fuel candidate value).length ≤ fuel + 1 := by
  induction fuel generalizing candidate value with
  | zero => simp [trialFrom]; split <;> simp
  | succ fuel ih =>
      simp only [trialFrom]
      split
      · split
        · simpa only [List.length_cons] using Nat.add_le_add_right (ih _ _) 1
        · exact (ih _ _).trans (by omega)
      · split <;> simp

theorem selected_prefix_length (bound : Nat) (orders : List Nat) (product : Nat) :
    (selectedPrefix bound orders product).length ≤ orders.length := by
  induction orders generalizing product with
  | nil => simp [selectedPrefix]
  | cons order rest ih =>
      simp only [selectedPrefix]
      split
      · simp
      · simpa only [List.length_cons] using Nat.add_le_add_right (ih _) 1

set_option maxHeartbeats 0 in
theorem official_factor_plan : factorPlan = factors := by
  decide +kernel

theorem selected_prefix_not_wide_early :
    ∀ count < factors.length, (factors.take count).prod ≤ baseOrder := by
  decide

theorem official_plan_query_count : factorPlan.length = 12 := by
  rw [official_factor_plan]
  rfl

theorem official_plan_comparison_budget : factorPlan.sum = 268069 := by
  rw [official_factor_plan]
  decide

abbrev seedAccepted (order candidate : Nat) : Prop :=
  let element := ModularArithmetic.powMod candidate ((fieldModulus - 1) / order) fieldModulus
  element ≠ 1 ∧ ModularArithmetic.powMod element order fieldModulus = 1

def seedFrom (order : Nat) : Nat → Nat → Option Nat
  | 0, _ => none
  | fuel + 1, candidate =>
      if seedAccepted order candidate then some candidate
      else seedFrom order fuel (candidate + 1)

theorem seed_success_stable (order fuel candidate found : Nat)
    (success : seedFrom order fuel candidate = some found) (extra : Nat) :
    seedFrom order (fuel + extra) candidate = some found := by
  induction fuel generalizing candidate with
  | zero => simp [seedFrom] at success
  | succ fuel ih =>
      by_cases accepted : seedAccepted order candidate
      · rw [Nat.succ_add, seedFrom, ite_eq_left accepted]
        rw [seedFrom, ite_eq_left accepted] at success
        exact success
      · rw [Nat.succ_add, seedFrom, ite_eq_right accepted]
        rw [seedFrom, ite_eq_right accepted] at success
        exact ih _ success

set_option maxHeartbeats 0 in
theorem four_candidates_suffice :
    ∀ order ∈ factors, seedFrom order 4 2 = some (hostCandidate order) := by
  decide +kernel

def firstSeed (order : Nat) : Option Nat := seedFrom order (fieldModulus - 2) 2

theorem first_seed_eq_host (order : Nat) (member : order ∈ factors) :
    firstSeed order = some (hostCandidate order) := by
  have large : 6 ≤ fieldModulus := by decide
  have fuel : fieldModulus - 2 = 4 + (fieldModulus - 6) := by omega
  rw [firstSeed, fuel]
  exact seed_success_stable order 4 2 (hostCandidate order)
    (four_candidates_suffice order member) (fieldModulus - 6)

theorem computed_seed_exact_order (order : Nat) (member : order ∈ factorPlan) :
    firstSeed order = some (hostCandidate order) ∧
      orderOf (certifiedHostBase order) = order := by
  rw [official_factor_plan] at member
  exact ⟨first_seed_eq_host order member, certified_host_order order member⟩

end Cryptopals.SubgroupPlan57
