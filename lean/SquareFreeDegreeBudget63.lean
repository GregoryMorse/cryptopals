import SquareFreeSource63

set_option autoImplicit false

/-! The source's coefficient-count multiplicity budget equals the actual
polynomial degree. This bounds both output size and manual stable sorting. -/
namespace Cryptopals.SquareFreeDegreeBudget63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordSquareFree SquareFreeSource63

abbrev Entry := SquareFreeSource63.Entry

def weight : List Entry → Nat
  | [] => 0
  | entry :: rest => entry.2 * (entry.1.length - 1) + weight rest

theorem product_monic (entries : List Entry) (good : ∀ entry ∈ entries, Good entry) : (yunProduct entries).Monic := by
  induction entries with
  | nil => exact monic_one
  | cons head rest ih =>
    have first := good head List.mem_cons_self
    have tailGood : ∀ entry ∈ rest, Good entry := fun entry member => good entry (List.mem_cons_of_mem _ member)
    exact (first.1.pow _).mul (ih tailGood)

theorem entry_length (entry : Entry) (good : Good entry) : entry.1.length = (denote entry.1).natDegree + 1 := by
  have nonempty := trimWords_nonempty_of_denote_nonzero entry.1 good.1.ne_zero
  have length := canonical_length_eq_degree_add_one entry.1 nonempty
  simpa only [good.2.1, denote_trimWords] using length

theorem weight_eq_product_degree (entries : List Entry) (good : ∀ entry ∈ entries, Good entry) :
    weight entries = (yunProduct entries).natDegree := by
  induction entries with
  | nil => simp only [weight, yunProduct, natDegree_one]
  | cons head rest ih =>
    have first := good head List.mem_cons_self
    have tailGood : ∀ entry ∈ rest, Good entry := fun entry member => good entry (List.mem_cons_of_mem _ member)
    rw [weight, entry_length head first, Nat.add_sub_cancel, ih tailGood, yunProduct,
      Polynomial.natDegree_mul (first.1.pow _).ne_zero (product_monic rest tailGood).ne_zero,
      Polynomial.natDegree_pow]

theorem length_le_weight (entries : List Entry) (good : ∀ entry ∈ entries, Good entry) : entries.length ≤ weight entries := by
  induction entries with
  | nil => exact Nat.le_refl 0
  | cons head rest ih =>
    have first := good head List.mem_cons_self
    have degreePositive := first.2.2.2.1
    have multiplicityPositive := first.2.2.2.2
    have tailGood : ∀ entry ∈ rest, Good entry := fun entry member => good entry (List.mem_cons_of_mem _ member)
    have tailBound := ih tailGood
    have positive : 0 < head.2 * (head.1.length - 1) := by
      rw [entry_length head first, Nat.add_sub_cancel]
      exact Nat.mul_pos multiplicityPositive degreePositive
    simp only [List.length_cons, weight]
    omega

theorem run_weight (input : Input) : weight (run input).entries = (denote input.value).natDegree := by
  rw [weight_eq_product_degree _ (run_good input), run_product]

theorem run_layer_bound (input : Input) : (run input).entries.length ≤ (denote input.value).natDegree := by
  rw [← run_weight input]
  exact length_le_weight _ (run_good input)

theorem output_sort_comparisons (input : Input) :
    StableMultiplicitySort63.comparisons (run input).entries ≤ (denote input.value).natDegree ^ 2 := by
  have compares := StableMultiplicitySort63.sort_comparisons_bound (run input).entries
  have size := run_layer_bound input
  nlinarith

def candidateEntries (input : Input) : List Entry :=
  if remaining input = [1] then (extraction input).entries
  else (extraction input).entries ++ double (run (rootInput input)).entries

theorem run_entries_sorted (input : Input) : (run input).entries = StableMultiplicitySort63.sort (candidateEntries input) := by
  rw [run]
  simp only [remaining_check, dite_true]
  unfold candidateEntries
  split <;> simp_all

theorem candidate_length (input : Input) : (candidateEntries input).length = (run input).entries.length := by
  rw [run_entries_sorted, StableMultiplicitySort63.sort_length]

theorem node_sort_comparisons (input : Input) :
    StableMultiplicitySort63.comparisons (candidateEntries input) ≤ (denote input.value).natDegree ^ 2 := by
  have bound := StableMultiplicitySort63.sort_comparisons_bound (candidateEntries input)
  rw [candidate_length] at bound
  have size := run_layer_bound input
  nlinarith

def sortWork (input : Input) : Nat :=
  if remaining input = [1] then StableMultiplicitySort63.comparisons (candidateEntries input)
  else StableMultiplicitySort63.comparisons (candidateEntries input) + sortWork (rootInput input)
  termination_by input.value.length
  decreasing_by apply root_strict; assumption

theorem whole_sort_comparisons (input : Input) : sortWork input ≤ 2 * (denote input.value).natDegree ^ 2 := by
  rw [sortWork]
  split
  · have node := node_sort_comparisons input
    omega
  · have node := node_sort_comparisons input
    have next := whole_sort_comparisons (rootInput input)
    have half := root_degree_bound input
    have squared := Nat.mul_self_le_mul_self half
    nlinarith
  termination_by input.value.length
  decreasing_by apply root_strict; assumption

/-- Algebraically distinct shared-GCD stages. The source-shaped evaluation
    count also includes the emitted-layer GCD; see `SquareFreeGcdCallWork63`. -/
theorem whole_gcd_budget (input : Input) : (run input).rounds + (run input).roots + 1 ≤ 3 * (denote input.value).natDegree + 1 := by
  have rounds := run_round_bound input
  have roots := run_root_degree_bound input
  omega

theorem whole_division_budget (input : Input) :
    2 * (run input).rounds + (run input).roots + 1 ≤ 5 * (denote input.value).natDegree + 1 := by
  have rounds := run_round_bound input
  have roots := run_root_degree_bound input
  omega

end Cryptopals.SquareFreeDegreeBudget63
