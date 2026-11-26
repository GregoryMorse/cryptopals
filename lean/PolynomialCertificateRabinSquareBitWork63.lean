import RabinSquareBitWork63
import PolynomialCertificatePrimeWork63

set_option autoImplicit false

/-! Accepted-certificate bit-charge bound for the manual field operations in
Rabin's cached modular squares. -/
namespace Cryptopals.PolynomialCertificateRabinSquareBitWork63

open PolynomialCertificateRabinWork63 PolynomialCertificatePrimeWork63
open RabinSquareBitWork63 PolynomialPostcondition63

abbrev Entry := SquareFreeSource63.Entry

theorem square_bit_cap_mono (left right : Nat) (bound : left ≤ right) :
    squareBitCap left ≤ squareBitCap right := by
  unfold squareBitCap
  gcongr

def factorSquareBits (entry : Entry)
    (good : SquareFreeSource63.Good entry) : Nat :=
  let input := factorInput entry good
  bitChargeRun (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))

theorem factor_square_bits_le_uniform (entry : Entry)
    (good : SquareFreeSource63.Good entry) (limit : Nat)
    (degreeBound : entry.1.length - 1 ≤ limit) :
    factorSquareBits entry good ≤
      (entry.1.length - 1) * (128 * squareBitCap (limit + 1)) := by
  let input := factorInput entry good
  have degreeEq := factor_input_degree entry good
  have inputWidth : input.value.length ≤ limit + 1 := by
    have positive := factor_input_positive entry good
    have rawDegree := degreeEq
    unfold RabinSource63.degree at positive rawDegree
    change input.value.length - 1 = entry.1.length - 1 at rawDegree
    omega
  have source := bit_charge_run_le_input_rounds
    (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))
    (initial_cache_width input.value input.nonempty)
  have cap := square_bit_cap_mono _ _ inputWidth
  have scaled := Nat.mul_le_mul_left (RabinSource63.degree input)
    (Nat.mul_le_mul_left 128 cap)
  calc
    factorSquareBits entry good ≤
        RabinSource63.degree input * (128 * squareBitCap input.value.length) := source
    _ ≤ RabinSource63.degree input * (128 * squareBitCap (limit + 1)) := scaled
    _ = (entry.1.length - 1) * (128 * squareBitCap (limit + 1)) := by
      rw [degreeEq]

def factorSquareBitsSum : (entries : List Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      factorSquareBits entry (good entry List.mem_cons_self) +
        factorSquareBitsSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem factor_square_bits_sum_le_uniform (entries : List Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (limit : Nat)
    (bound : ∀ entry ∈ entries, entry.1.length - 1 ≤ limit) :
    factorSquareBitsSum entries good ≤
      SquareFreeDegreeBudget63.weight entries *
        (128 * squareBitCap (limit + 1)) := by
  induction entries with
  | nil => simp [factorSquareBitsSum, SquareFreeDegreeBudget63.weight]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have laterBound : ∀ e ∈ rest, e.1.length - 1 ≤ limit :=
        fun e member => bound e (List.mem_cons_of_mem _ member)
      have head := factor_square_bits_le_uniform entry first limit
        (bound entry List.mem_cons_self)
      have tail := ih later laterBound
      have oneLe : 1 ≤ entry.2 := by
        have positive := first.2.2.2.2
        omega
      have weighted : entry.1.length - 1 ≤
          entry.2 * (entry.1.length - 1) := by
        calc
          _ = 1 * (entry.1.length - 1) := by simp
          _ ≤ entry.2 * (entry.1.length - 1) :=
            Nat.mul_le_mul_right _ oneLe
      have headWeighted : factorSquareBits entry first ≤
          (entry.2 * (entry.1.length - 1)) *
            (128 * squareBitCap (limit + 1)) :=
        head.trans (Nat.mul_le_mul_right _ weighted)
      simp only [factorSquareBitsSum, SquareFreeDegreeBudget63.weight]
      calc
        _ ≤ (entry.2 * (entry.1.length - 1)) *
              (128 * squareBitCap (limit + 1)) +
            SquareFreeDegreeBudget63.weight rest *
              (128 * squareBitCap (limit + 1)) :=
          Nat.add_le_add headWeighted tail
        _ = (entry.2 * (entry.1.length - 1) +
              SquareFreeDegreeBudget63.weight rest) *
                (128 * squareBitCap (limit + 1)) := by ring

theorem accepted_rabin_square_bits_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    factorSquareBitsSum entries (acceptedGood entries remaining accepted) ≤
      remaining * (128 * squareBitCap (remaining + 1)) := by
  let good := acceptedGood entries remaining accepted
  have weight := (budget_check_sound entries remaining accepted).2
  have bound : ∀ entry ∈ entries, entry.1.length - 1 ≤ remaining := by
    intro entry member
    have entryBound := member_degree_le_weight entries good entry member
    rw [weight] at entryBound
    exact entryBound
  have work := factor_square_bits_sum_le_uniform entries good remaining bound
  rw [weight] at work
  exact work

end Cryptopals.PolynomialCertificateRabinSquareBitWork63
