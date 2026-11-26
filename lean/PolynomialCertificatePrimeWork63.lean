import PolynomialCertificateRabinWork63
import TrialPrimeDivisorsWork63

set_option autoImplicit false

/-! Degree-budget sum for the covered trial-prime and target-map work
performed before each accepted Rabin factor check. -/
namespace Cryptopals.PolynomialCertificatePrimeWork63

open PolynomialCertificateRabinWork63 TrialPrimeDivisors63
open TrialPrimeDivisorsWork63 PolynomialPostcondition63

abbrev Entry := SquareFreeSource63.Entry

def coveredPrimeWorkFor (entry : Entry) (good : SquareFreeSource63.Good entry) : Nat :=
  let input := factorInput entry good
  let positive := factor_input_positive entry good
  rounds (initial (RabinSource63.degree input) positive) +
    divisionWork (initial (RabinSource63.degree input) positive) +
      (RabinSource63.targets input positive).length

theorem factor_targets_length_le_twice_degree (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    (RabinSource63.targets (factorInput entry good)
      (factor_input_positive entry good)).length ≤
        2 * (entry.1.length - 1) := by
  have size := primes_length_le_degree
    (RabinSource63.degree (factorInput entry good))
    (factor_input_positive entry good)
  have positive := factor_input_positive entry good
  unfold RabinSource63.targets
  simp only [List.length_map]
  have degreeEq := factor_input_degree entry good
  omega

theorem covered_prime_work_for_le (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    coveredPrimeWorkFor entry good ≤ 4 * (entry.1.length - 1) := by
  have trial := trial_rounds_and_divisions_le
    (RabinSource63.degree (factorInput entry good))
    (factor_input_positive entry good)
  have degreeEq := factor_input_degree entry good
  have targets := factor_targets_length_le_twice_degree entry good
  dsimp only [coveredPrimeWorkFor]
  omega

def coveredPrimeWorkSum : (entries : List Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      coveredPrimeWorkFor entry (good entry List.mem_cons_self) +
        coveredPrimeWorkSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem covered_prime_work_sum_le_weight (entries : List Entry) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry),
      coveredPrimeWorkSum entries good ≤
        4 * SquareFreeDegreeBudget63.weight entries := by
  induction entries with
  | nil => intro good; simp [coveredPrimeWorkSum, SquareFreeDegreeBudget63.weight]
  | cons entry rest ih =>
      intro good
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have head := covered_prime_work_for_le entry first
      have tail := ih later
      have oneLe : 1 ≤ entry.2 := by
        have positive := first.2.2.2.2
        omega
      have weighted : entry.1.length - 1 ≤
          entry.2 * (entry.1.length - 1) := by
        calc
          _ = 1 * (entry.1.length - 1) := by simp
          _ ≤ entry.2 * (entry.1.length - 1) :=
            Nat.mul_le_mul_right _ oneLe
      simp only [coveredPrimeWorkSum, SquareFreeDegreeBudget63.weight]
      omega

theorem accepted_covered_prime_work_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    coveredPrimeWorkSum entries (acceptedGood entries remaining accepted) ≤
      4 * remaining := by
  have work := covered_prime_work_sum_le_weight entries
    (acceptedGood entries remaining accepted)
  have weight := (budget_check_sound entries remaining accepted).2
  rw [weight] at work
  exact work

theorem member_degree_le_weight (entries : List Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (entry : Entry) (member : entry ∈ entries) :
    entry.1.length - 1 ≤ SquareFreeDegreeBudget63.weight entries := by
  induction entries with
  | nil => cases member
  | cons first rest ih =>
      rcases List.mem_cons.mp member with same | later
      · subst entry
        have positive := (good first List.mem_cons_self).2.2.2.2
        have oneLe : 1 ≤ first.2 := by omega
        have weighted : first.1.length - 1 ≤
            first.2 * (first.1.length - 1) := by
          calc
            _ = 1 * (first.1.length - 1) := by simp
            _ ≤ first.2 * (first.1.length - 1) :=
              Nat.mul_le_mul_right _ oneLe
        simp only [SquareFreeDegreeBudget63.weight]
        omega
      · have laterGood : ∀ e ∈ rest, SquareFreeSource63.Good e :=
          fun e proof => good e (List.mem_cons_of_mem _ proof)
        have tail := ih laterGood later
        simp only [SquareFreeDegreeBudget63.weight]
        omega

def membershipCellsSum : (entries : List Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      (countedFor entry (good entry List.mem_cons_self)).rounds *
        (RabinSource63.targets (factorInput entry (good entry List.mem_cons_self))
          (factor_input_positive entry (good entry List.mem_cons_self))).length +
        membershipCellsSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem membership_cells_sum_le_uniform (entries : List Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (limit : Nat)
    (bound : ∀ (entry : Entry) (member : entry ∈ entries),
      (RabinSource63.targets (factorInput entry (good entry member))
        (factor_input_positive entry (good entry member))).length ≤ limit) :
    membershipCellsSum entries good ≤ limit * roundsSum entries good := by
  induction entries with
  | nil => simp [membershipCellsSum, roundsSum]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have head := bound entry List.mem_cons_self
      have laterBound : ∀ (e : Entry) (member : e ∈ rest),
          (RabinSource63.targets (factorInput e (later e member))
            (factor_input_positive e (later e member))).length ≤ limit :=
        fun e member => bound e (List.mem_cons_of_mem _ member)
      have tail := ih later laterBound
      simp only [membershipCellsSum, roundsSum]
      have headMul := Nat.mul_le_mul_left (countedFor entry first).rounds head
      calc
        _ ≤ (countedFor entry first).rounds * limit +
            limit * roundsSum rest later := Nat.add_le_add headMul tail
        _ = limit * ((countedFor entry first).rounds +
            roundsSum rest later) := by ring

theorem accepted_membership_cells_le_degree_square (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    membershipCellsSum entries (acceptedGood entries remaining accepted) ≤
      2 * remaining * remaining := by
  let good := acceptedGood entries remaining accepted
  have weight := (budget_check_sound entries remaining accepted).2
  have uniform : ∀ (entry : Entry) (member : entry ∈ entries),
      (RabinSource63.targets (factorInput entry (good entry member))
        (factor_input_positive entry (good entry member))).length ≤
          2 * remaining := by
    intro entry member
    have degreeBound := member_degree_le_weight entries good entry member
    rw [weight] at degreeBound
    have targetBound := factor_targets_length_le_twice_degree entry (good entry member)
    omega
  have cells := membership_cells_sum_le_uniform entries good (2 * remaining) uniform
  have roundsBound := accepted_rabin_rounds_le_degree entries remaining accepted
  calc
    membershipCellsSum entries good ≤
        (2 * remaining) * roundsSum entries good := cells
    _ ≤ (2 * remaining) * remaining :=
      Nat.mul_le_mul_left _ roundsBound
    _ = 2 * remaining * remaining := by ring

def foundAppendCellsFor (entry : Entry) (good : SquareFreeSource63.Good entry) : Nat :=
  let input := factorInput entry good
  foundAppendWork (initial (RabinSource63.degree input)
    (factor_input_positive entry good))

theorem found_append_cells_for_le_square (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    foundAppendCellsFor entry good ≤
      (entry.1.length - 1) * (entry.1.length - 1) := by
  have per := trial_found_append_cells_le_square
    (RabinSource63.degree (factorInput entry good))
    (factor_input_positive entry good)
  have degreeEq := factor_input_degree entry good
  dsimp only [foundAppendCellsFor]
  calc
    _ ≤ RabinSource63.degree (factorInput entry good) *
        RabinSource63.degree (factorInput entry good) := per
    _ = (entry.1.length - 1) * (entry.1.length - 1) := by rw [degreeEq]

def foundAppendCellsSum : (entries : List Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      foundAppendCellsFor entry (good entry List.mem_cons_self) +
        foundAppendCellsSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem found_append_cells_sum_le_uniform (entries : List Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (limit : Nat)
    (bound : ∀ entry ∈ entries, entry.1.length - 1 ≤ limit) :
    foundAppendCellsSum entries good ≤
      limit * SquareFreeDegreeBudget63.weight entries := by
  induction entries with
  | nil => simp [foundAppendCellsSum, SquareFreeDegreeBudget63.weight]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have laterBound : ∀ e ∈ rest, e.1.length - 1 ≤ limit :=
        fun e member => bound e (List.mem_cons_of_mem _ member)
      have headSquare := found_append_cells_for_le_square entry first
      have degreeBound := bound entry List.mem_cons_self
      have oneLe : 1 ≤ entry.2 := by
        have positive := first.2.2.2.2
        omega
      have weighted : entry.1.length - 1 ≤
          entry.2 * (entry.1.length - 1) := by
        calc
          _ = 1 * (entry.1.length - 1) := by simp
          _ ≤ entry.2 * (entry.1.length - 1) :=
            Nat.mul_le_mul_right _ oneLe
      have head : foundAppendCellsFor entry first ≤
          limit * (entry.2 * (entry.1.length - 1)) := by
        calc
          _ ≤ (entry.1.length - 1) * (entry.1.length - 1) := headSquare
          _ ≤ limit * (entry.1.length - 1) :=
            Nat.mul_le_mul_right _ degreeBound
          _ ≤ limit * (entry.2 * (entry.1.length - 1)) :=
            Nat.mul_le_mul_left _ weighted
      have tail := ih later laterBound
      simp only [foundAppendCellsSum, SquareFreeDegreeBudget63.weight]
      calc
        _ ≤ limit * (entry.2 * (entry.1.length - 1)) +
            limit * SquareFreeDegreeBudget63.weight rest :=
          Nat.add_le_add head tail
        _ = limit * (entry.2 * (entry.1.length - 1) +
            SquareFreeDegreeBudget63.weight rest) := by ring

theorem accepted_found_append_cells_le_degree_square (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    foundAppendCellsSum entries (acceptedGood entries remaining accepted) ≤
      remaining * remaining := by
  let good := acceptedGood entries remaining accepted
  have weight := (budget_check_sound entries remaining accepted).2
  have bound : ∀ entry ∈ entries, entry.1.length - 1 ≤ remaining := by
    intro entry member
    have entryBound := member_degree_le_weight entries good entry member
    rw [weight] at entryBound
    exact entryBound
  have work := found_append_cells_sum_le_uniform entries good remaining bound
  rw [weight] at work
  exact work

def terminalAppendCellsFor (entry : Entry)
    (good : SquareFreeSource63.Good entry) : Nat :=
  (terminalAppend (RabinSource63.degree (factorInput entry good))
    (factor_input_positive entry good)).2

theorem terminal_append_cells_for_le (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    terminalAppendCellsFor entry good ≤ entry.1.length := by
  have cells := terminal_append_cells_le_degree
    (RabinSource63.degree (factorInput entry good))
    (factor_input_positive entry good)
  have degreeEq := factor_input_degree entry good
  have positive := factor_input_positive entry good
  unfold terminalAppendCellsFor
  omega

def terminalAppendCellsSum : (entries : List Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      terminalAppendCellsFor entry (good entry List.mem_cons_self) +
        terminalAppendCellsSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem terminal_append_cells_sum_le_weight (entries : List Entry) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry),
      terminalAppendCellsSum entries good ≤
        SquareFreeDegreeBudget63.weight entries + entries.length := by
  induction entries with
  | nil => intro good; simp [terminalAppendCellsSum, SquareFreeDegreeBudget63.weight]
  | cons entry rest ih =>
      intro good
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have head := terminal_append_cells_for_le entry first
      have tail := ih later
      have oneLe : 1 ≤ entry.2 := by
        have positive := first.2.2.2.2
        omega
      have weighted : entry.1.length - 1 ≤
          entry.2 * (entry.1.length - 1) := by
        calc
          _ = 1 * (entry.1.length - 1) := by simp
          _ ≤ entry.2 * (entry.1.length - 1) :=
            Nat.mul_le_mul_right _ oneLe
      have degreePositive : 0 < entry.1.length - 1 := by
        have normalized := factor_input_positive entry first
        rw [factor_input_degree] at normalized
        exact normalized
      simp only [terminalAppendCellsSum, SquareFreeDegreeBudget63.weight,
        List.length_cons]
      omega

theorem accepted_terminal_append_cells_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    terminalAppendCellsSum entries (acceptedGood entries remaining accepted) ≤
      2 * remaining := by
  let good := acceptedGood entries remaining accepted
  have weight := (budget_check_sound entries remaining accepted).2
  have cells := terminal_append_cells_sum_le_weight entries good
  have count := SquareFreeDegreeBudget63.length_le_weight entries good
  rw [weight] at cells count
  omega

theorem accepted_prime_list_and_trial_work_le (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    coveredPrimeWorkSum entries (acceptedGood entries remaining accepted) +
      foundAppendCellsSum entries (acceptedGood entries remaining accepted) +
        terminalAppendCellsSum entries (acceptedGood entries remaining accepted) ≤
          remaining * remaining + 6 * remaining := by
  have covered := accepted_covered_prime_work_le_degree entries remaining accepted
  have found := accepted_found_append_cells_le_degree_square entries remaining accepted
  have terminal := accepted_terminal_append_cells_le_degree entries remaining accepted
  omega

theorem accepted_prime_and_membership_work_le (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    coveredPrimeWorkSum entries (acceptedGood entries remaining accepted) +
      foundAppendCellsSum entries (acceptedGood entries remaining accepted) +
        terminalAppendCellsSum entries (acceptedGood entries remaining accepted) +
          membershipCellsSum entries (acceptedGood entries remaining accepted) ≤
            3 * remaining * remaining + 6 * remaining := by
  have prep := accepted_prime_list_and_trial_work_le entries remaining accepted
  have membership := accepted_membership_cells_le_degree_square entries remaining accepted
  nlinarith

end Cryptopals.PolynomialCertificatePrimeWork63
