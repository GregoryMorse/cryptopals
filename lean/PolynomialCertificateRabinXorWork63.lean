import RabinWitnessXorWork63
import PolynomialCertificatePrimeWork63

set_option autoImplicit false

/-! Sum the source-selected Rabin witness input cells and manual coefficient
XORs over an accepted factor certificate. -/
namespace Cryptopals.PolynomialCertificateRabinXorWork63

open PolynomialCertificateRabinWork63 PolynomialCertificatePrimeWork63
open RabinWitnessXorWork63 PolynomialPostcondition63

abbrev Entry := SquareFreeSource63.Entry

theorem factor_width_le (entry : Entry)
    (good : SquareFreeSource63.Good entry) (limit : Nat)
    (degreeBound : entry.1.length - 1 ≤ limit) :
    (factorInput entry good).value.length ≤ limit + 1 := by
  have degreeEq := factor_input_degree entry good
  have positive := factor_input_positive entry good
  unfold RabinSource63.degree at degreeEq positive
  omega

def factorInputCells (entry : Entry)
    (good : SquareFreeSource63.Good entry) : Nat :=
  let input := factorInput entry good
  inputCellsRun (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))

def factorXorCalls (entry : Entry)
    (good : SquareFreeSource63.Good entry) : Nat :=
  let input := factorInput entry good
  xorCallsRun (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))

theorem factor_input_cells_le_counted (entry : Entry)
    (good : SquareFreeSource63.Good entry) (limit : Nat)
    (degreeBound : entry.1.length - 1 ≤ limit) :
    factorInputCells entry good ≤
      (countedFor entry good).gcds * (2 * (limit + 1)) := by
  let input := factorInput entry good
  have width := factor_width_le entry good limit degreeBound
  exact input_cells_run_le_counted
    (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))
    (limit + 1) width

theorem factor_xor_calls_le_counted (entry : Entry)
    (good : SquareFreeSource63.Good entry) (limit : Nat)
    (degreeBound : entry.1.length - 1 ≤ limit) :
    factorXorCalls entry good ≤
      (countedFor entry good).gcds * witnessXorCap (limit + 1) := by
  let input := factorInput entry good
  have width := factor_width_le entry good limit degreeBound
  exact xor_calls_run_le_counted
    (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))
    (limit + 1) width

def metricSum (metric : ∀ (entry : Entry), SquareFreeSource63.Good entry → Nat) :
    (entries : List Entry) →
      (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      metric entry (good entry List.mem_cons_self) +
        metricSum metric rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem metric_sum_le_gcds
    (metric : ∀ (entry : Entry), SquareFreeSource63.Good entry → Nat)
    (cap : Nat) (entries : List Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (bound : ∀ (entry : Entry) (member : entry ∈ entries),
      metric entry (good entry member) ≤
        (countedFor entry (good entry member)).gcds * cap) :
    metricSum metric entries good ≤ gcdsSum entries good * cap := by
  induction entries with
  | nil => simp [metricSum, gcdsSum]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have laterBound : ∀ (e : Entry) (member : e ∈ rest),
          metric e (later e member) ≤
            (countedFor e (later e member)).gcds * cap :=
        fun e member => bound e (List.mem_cons_of_mem _ member)
      have head := bound entry List.mem_cons_self
      have tail := ih later laterBound
      simp only [metricSum, gcdsSum]
      calc
        _ ≤ (countedFor entry first).gcds * cap +
            gcdsSum rest later * cap := Nat.add_le_add head tail
        _ = ((countedFor entry first).gcds + gcdsSum rest later) * cap := by ring

theorem accepted_input_cells_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    metricSum factorInputCells entries
      (acceptedGood entries remaining accepted) ≤
        remaining * (2 * (remaining + 1)) := by
  let good := acceptedGood entries remaining accepted
  have weight := (budget_check_sound entries remaining accepted).2
  have bound : ∀ (entry : Entry) (member : entry ∈ entries),
      factorInputCells entry (good entry member) ≤
        (countedFor entry (good entry member)).gcds *
          (2 * (remaining + 1)) := by
    intro entry member
    have degreeBound := member_degree_le_weight entries good entry member
    rw [weight] at degreeBound
    exact factor_input_cells_le_counted entry (good entry member)
      remaining degreeBound
  have cells := metric_sum_le_gcds factorInputCells
    (2 * (remaining + 1)) entries good bound
  have calls := accepted_rabin_gcds_le_degree entries remaining accepted
  exact cells.trans (Nat.mul_le_mul_right _ calls)

theorem accepted_xor_calls_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    metricSum factorXorCalls entries
      (acceptedGood entries remaining accepted) ≤
        remaining * witnessXorCap (remaining + 1) := by
  let good := acceptedGood entries remaining accepted
  have weight := (budget_check_sound entries remaining accepted).2
  have bound : ∀ (entry : Entry) (member : entry ∈ entries),
      factorXorCalls entry (good entry member) ≤
        (countedFor entry (good entry member)).gcds *
          witnessXorCap (remaining + 1) := by
    intro entry member
    have degreeBound := member_degree_le_weight entries good entry member
    rw [weight] at degreeBound
    exact factor_xor_calls_le_counted entry (good entry member)
      remaining degreeBound
  have cells := metric_sum_le_gcds factorXorCalls
    (witnessXorCap (remaining + 1)) entries good bound
  have calls := accepted_rabin_gcds_le_degree entries remaining accepted
  exact cells.trans (Nat.mul_le_mul_right _ calls)

theorem accepted_xor_bit_charge_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    128 * metricSum factorXorCalls entries
      (acceptedGood entries remaining accepted) ≤
        128 * (remaining * witnessXorCap (remaining + 1)) :=
  Nat.mul_le_mul_left 128
    (accepted_xor_calls_le_degree entries remaining accepted)

end Cryptopals.PolynomialCertificateRabinXorWork63
