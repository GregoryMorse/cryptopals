import RabinWitnessBitWork63
import PolynomialCertificateRabinWitnessWork63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialCertificateRabinWitnessBitWork63

open PolynomialCertificateRabinWork63 PolynomialCertificatePrimeWork63
open RabinWitnessBitWork63 PolynomialPostcondition63

abbrev Entry := SquareFreeSource63.Entry

/-- Charge exactly the witness GCDs executed by one accepted Rabin factor
certificate, through the source-shaped early-stop recurrence. -/
def factorWitnessBits (entry : Entry)
    (good : SquareFreeSource63.Good entry) : Nat :=
  let input := factorInput entry good
  gcdBitsRun (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))

theorem factor_witness_bits_le_counted (entry : Entry)
    (good : SquareFreeSource63.Good entry) (limit : Nat)
    (degreeBound : entry.1.length - 1 ≤ limit) :
    factorWitnessBits entry good ≤
      (countedFor entry good).gcds * witnessBitCap (limit + 1) := by
  let input := factorInput entry good
  have widthBound : input.value.length ≤ limit + 1 := by
    have degreeEq := factor_input_degree entry good
    have positive := factor_input_positive entry good
    unfold RabinSource63.degree at degreeEq positive
    change input.value.length - 1 = entry.1.length - 1 at degreeEq
    omega
  exact gcd_bits_run_le_counted_gcds
    (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))
    (limit + 1) widthBound

def witnessBitsSum : (entries : List Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      factorWitnessBits entry (good entry List.mem_cons_self) +
        witnessBitsSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem witness_bits_sum_le_counted (entries : List Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (limit : Nat)
    (bound : ∀ entry ∈ entries, entry.1.length - 1 ≤ limit) :
    witnessBitsSum entries good ≤
      gcdsSum entries good * witnessBitCap (limit + 1) := by
  induction entries with
  | nil => simp [witnessBitsSum, gcdsSum]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have laterBound : ∀ e ∈ rest, e.1.length - 1 ≤ limit :=
        fun e member => bound e (List.mem_cons_of_mem _ member)
      have head := factor_witness_bits_le_counted entry first limit
        (bound entry List.mem_cons_self)
      have tail := ih later laterBound
      simp only [witnessBitsSum, gcdsSum]
      calc
        _ ≤ (countedFor entry first).gcds * witnessBitCap (limit + 1) +
            gcdsSum rest later * witnessBitCap (limit + 1) :=
          Nat.add_le_add head tail
        _ = ((countedFor entry first).gcds + gcdsSum rest later) *
              witnessBitCap (limit + 1) := by ring

theorem accepted_witness_bits_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    witnessBitsSum entries (acceptedGood entries remaining accepted) ≤
      remaining * witnessBitCap (remaining + 1) := by
  let good := acceptedGood entries remaining accepted
  have weight := (budget_check_sound entries remaining accepted).2
  have bound : ∀ entry ∈ entries, entry.1.length - 1 ≤ remaining := by
    intro entry member
    have entryBound := member_degree_le_weight entries good entry member
    rw [weight] at entryBound
    exact entryBound
  have bits := witness_bits_sum_le_counted entries good remaining bound
  have gcds := accepted_rabin_gcds_le_degree entries remaining accepted
  exact bits.trans (Nat.mul_le_mul_right _ gcds)

end Cryptopals.PolynomialCertificateRabinWitnessBitWork63
