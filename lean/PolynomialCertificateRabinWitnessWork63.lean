import RabinWitnessGCDWork63
import PolynomialCertificatePrimeWork63

set_option autoImplicit false

/-! Accepted-certificate sum of actual Rabin witness GCD calls, each charged
by the verified manual Euclidean and monic-normalization cell bound. -/
namespace Cryptopals.PolynomialCertificateRabinWitnessWork63

open PolynomialCertificateRabinWork63 PolynomialCertificatePrimeWork63
open RabinWitnessGCDWork63 PolynomialPostcondition63

abbrev Entry := SquareFreeSource63.Entry

def factorWitnessCells (entry : Entry)
    (good : SquareFreeSource63.Good entry) : Nat :=
  let input := factorInput entry good
  gcdCellsRun (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))

theorem factor_witness_cells_le_counted (entry : Entry)
    (good : SquareFreeSource63.Good entry) (limit : Nat)
    (degreeBound : entry.1.length - 1 ≤ limit) :
    factorWitnessCells entry good ≤
      (countedFor entry good).gcds * witnessCellCap (limit + 1) := by
  let input := factorInput entry good
  have widthBound : input.value.length ≤ limit + 1 := by
    have degreeEq := factor_input_degree entry good
    have positive := factor_input_positive entry good
    unfold RabinSource63.degree at degreeEq positive
    change input.value.length - 1 = entry.1.length - 1 at degreeEq
    omega
  have cells := gcd_cells_run_le_counted_gcds
    (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))
    (limit + 1) widthBound
  exact cells

def witnessCellsSum : (entries : List Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      factorWitnessCells entry (good entry List.mem_cons_self) +
        witnessCellsSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem witness_cells_sum_le_counted (entries : List Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (limit : Nat)
    (bound : ∀ entry ∈ entries, entry.1.length - 1 ≤ limit) :
    witnessCellsSum entries good ≤
      gcdsSum entries good * witnessCellCap (limit + 1) := by
  induction entries with
  | nil => simp [witnessCellsSum, gcdsSum]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have laterBound : ∀ e ∈ rest, e.1.length - 1 ≤ limit :=
        fun e member => bound e (List.mem_cons_of_mem _ member)
      have head := factor_witness_cells_le_counted entry first limit
        (bound entry List.mem_cons_self)
      have tail := ih later laterBound
      simp only [witnessCellsSum, gcdsSum]
      calc
        _ ≤ (countedFor entry first).gcds * witnessCellCap (limit + 1) +
            gcdsSum rest later * witnessCellCap (limit + 1) :=
          Nat.add_le_add head tail
        _ = ((countedFor entry first).gcds + gcdsSum rest later) *
              witnessCellCap (limit + 1) := by ring

theorem accepted_witness_cells_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    witnessCellsSum entries (acceptedGood entries remaining accepted) ≤
      remaining * witnessCellCap (remaining + 1) := by
  let good := acceptedGood entries remaining accepted
  have weight := (budget_check_sound entries remaining accepted).2
  have bound : ∀ entry ∈ entries, entry.1.length - 1 ≤ remaining := by
    intro entry member
    have entryBound := member_degree_le_weight entries good entry member
    rw [weight] at entryBound
    exact entryBound
  have cells := witness_cells_sum_le_counted entries good remaining bound
  have gcds := accepted_rabin_gcds_le_degree entries remaining accepted
  exact cells.trans (Nat.mul_le_mul_right _ gcds)

end Cryptopals.PolynomialCertificateRabinWitnessWork63
