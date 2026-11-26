import PolynomialCertificatePrimeWork63
import TrialPrimeGuardWork63

set_option autoImplicit false

/-! Accepted-factor sum for the source trial-prime control tests, including
the failed test at each loop exit. -/
namespace Cryptopals.PolynomialCertificateGuardWork63

open PolynomialCertificateRabinWork63 PolynomialCertificatePrimeWork63
open TrialPrimeGuardWork63 PolynomialPostcondition63

abbrev Entry := SquareFreeSource63.Entry

def factorPrimeGuards (entry : Entry) (good : SquareFreeSource63.Good entry) : Nat :=
  allPrimeGuards (RabinSource63.degree (factorInput entry good))
    (factor_input_positive entry good)

theorem factor_prime_guards_le_five_degree (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    factorPrimeGuards entry good ≤ 5 * (entry.1.length - 1) := by
  have guards := all_prime_guards_le
    (RabinSource63.degree (factorInput entry good))
    (factor_input_positive entry good)
  have positive := factor_input_positive entry good
  have degreeEq := factor_input_degree entry good
  unfold factorPrimeGuards
  omega

def primeGuardsSum : (entries : List Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      factorPrimeGuards entry (good entry List.mem_cons_self) +
        primeGuardsSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem prime_guards_sum_le_weight (entries : List Entry) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry),
      primeGuardsSum entries good ≤
        5 * SquareFreeDegreeBudget63.weight entries := by
  induction entries with
  | nil => intro good; simp [primeGuardsSum, SquareFreeDegreeBudget63.weight]
  | cons entry rest ih =>
      intro good
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have head := factor_prime_guards_le_five_degree entry first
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
      have headWeighted : factorPrimeGuards entry first ≤
          5 * (entry.2 * (entry.1.length - 1)) :=
        head.trans (Nat.mul_le_mul_left 5 weighted)
      simp only [primeGuardsSum, SquareFreeDegreeBudget63.weight]
      calc
        _ ≤ 5 * (entry.2 * (entry.1.length - 1)) +
            5 * SquareFreeDegreeBudget63.weight rest :=
          Nat.add_le_add headWeighted tail
        _ = 5 * (entry.2 * (entry.1.length - 1) +
            SquareFreeDegreeBudget63.weight rest) := by ring

theorem accepted_prime_guards_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    primeGuardsSum entries (acceptedGood entries remaining accepted) ≤
      5 * remaining := by
  have work := prime_guards_sum_le_weight entries
    (acceptedGood entries remaining accepted)
  have weight := (budget_check_sound entries remaining accepted).2
  rw [weight] at work
  exact work

theorem accepted_prime_control_and_list_work_le (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    coveredPrimeWorkSum entries (acceptedGood entries remaining accepted) +
      foundAppendCellsSum entries (acceptedGood entries remaining accepted) +
        terminalAppendCellsSum entries (acceptedGood entries remaining accepted) +
          membershipCellsSum entries (acceptedGood entries remaining accepted) +
            primeGuardsSum entries (acceptedGood entries remaining accepted) ≤
              3 * remaining * remaining + 11 * remaining := by
  have lists := accepted_prime_and_membership_work_le entries remaining accepted
  have guards := accepted_prime_guards_le_degree entries remaining accepted
  nlinarith

end Cryptopals.PolynomialCertificateGuardWork63
