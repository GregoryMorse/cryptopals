import PolynomialPostcondition63
import RabinSource63

set_option autoImplicit false

/-! Aggregate the counted Rabin irreducibility-loop work over an accepted
factor certificate. Every checked factor has positive multiplicity, so its
degree contributes to the accepted total degree budget. -/
namespace Cryptopals.PolynomialCertificateRabinWork63

open GF128WordPolynomial GF128WordDivision PolynomialWordCanonical
open SquareFreeSource63 PolynomialNormalization63 PolynomialPostcondition63

abbrev Word := GF128Bit.Word
abbrev Entry := SquareFreeSource63.Entry

theorem factor_nonempty (entry : Entry) (good : SquareFreeSource63.Good entry) :
    trimWords entry.1 ≠ [] :=
  trimWords_nonempty_of_denote_nonzero _ good.1.ne_zero

def factorInput (entry : Entry) (good : SquareFreeSource63.Good entry) :
    SquareFreeSource63.Input :=
  normalized entry.1 (factor_nonempty entry good)

theorem factor_input_degree (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    RabinSource63.degree (factorInput entry good) = entry.1.length - 1 := by
  have canonical := canonical_length_eq_degree_add_one
    entry.1 (factor_nonempty entry good)
  rw [good.2.1] at canonical
  calc
    RabinSource63.degree (factorInput entry good) =
        (denote (factorInput entry good).value).natDegree :=
      RabinSource63.degree_eq _
    _ = (denote entry.1).natDegree := by
      unfold factorInput
      exact normalized_degree _ _
    _ = entry.1.length - 1 := by omega

theorem factor_input_positive (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    0 < RabinSource63.degree (factorInput entry good) := by
  rw [RabinSource63.degree_eq]
  unfold factorInput
  rw [normalized_degree]
  exact good.2.2.2.1

def countedFor (entry : Entry) (good : SquareFreeSource63.Good entry) :
    RabinSource63.Counted :=
  let input := factorInput entry good
  RabinSource63.counted (RabinSource63.degree input)
    (RabinCached63.initial input.value input.nonempty)
    (RabinSource63.targets input (factor_input_positive entry good))

theorem counted_for_result (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    (countedFor entry good).accepted = irreducibleWords entry.1 := by
  unfold countedFor
  rw [RabinSource63.counted_refines]
  have pos : 0 < RabinSource63.degree
      (normalized entry.1 (factor_nonempty entry good)) :=
    factor_input_positive entry good
  simp [irreducibleWords, RabinSource63.isIrreducible,
    factor_nonempty entry good, pos, factorInput]

theorem counted_for_rounds_le_degree (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    (countedFor entry good).rounds ≤ entry.1.length - 1 := by
  have work := (RabinSource63.counted_work
    (RabinSource63.degree (factorInput entry good))
    (RabinCached63.initial (factorInput entry good).value
      (factorInput entry good).nonempty)
    (RabinSource63.targets (factorInput entry good)
      (factor_input_positive entry good))).2
  change (countedFor entry good).rounds ≤ entry.1.length - 1
  exact work.trans (le_of_eq (factor_input_degree entry good))

theorem counted_for_gcds_le_rounds (entry : Entry)
    (good : SquareFreeSource63.Good entry) :
    (countedFor entry good).gcds ≤ (countedFor entry good).rounds := by
  exact (RabinSource63.counted_work
    (RabinSource63.degree (factorInput entry good))
    (RabinCached63.initial (factorInput entry good).value
      (factorInput entry good).nonempty)
    (RabinSource63.targets (factorInput entry good)
      (factor_input_positive entry good))).1

def roundsSum : (entries : List Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      (countedFor entry (good entry List.mem_cons_self)).rounds +
        roundsSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

def gcdsSum : (entries : List Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      (countedFor entry (good entry List.mem_cons_self)).gcds +
        gcdsSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

theorem rounds_sum_le_weight (entries : List Entry) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry),
      roundsSum entries good ≤ SquareFreeDegreeBudget63.weight entries := by
  induction entries with
  | nil => intro good; simp [roundsSum, SquareFreeDegreeBudget63.weight]
  | cons entry rest ih =>
      intro good
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have head := counted_for_rounds_le_degree entry first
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
      simp only [roundsSum, SquareFreeDegreeBudget63.weight]
      omega

theorem gcds_sum_le_rounds_sum (entries : List Entry) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry),
      gcdsSum entries good ≤ roundsSum entries good := by
  induction entries with
  | nil => intro good; simp [gcdsSum, roundsSum]
  | cons entry rest ih =>
      intro good
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have head := counted_for_gcds_le_rounds entry first
      have tail := ih later
      simp only [gcdsSum, roundsSum]
      omega

theorem acceptedGood (entries : List Entry) (remaining : Nat)
    (accepted : budgetCheck entries remaining = true) :
    ∀ entry ∈ entries, SquareFreeSource63.Good entry :=
  fun entry member => ((budget_check_sound entries remaining accepted).1
    entry member).1

theorem accepted_rabin_rounds_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    roundsSum entries (acceptedGood entries remaining accepted) ≤ remaining := by
  have work := rounds_sum_le_weight entries
    (acceptedGood entries remaining accepted)
  have weight := (budget_check_sound entries remaining accepted).2
  rw [weight] at work
  exact work

theorem accepted_rabin_gcds_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    gcdsSum entries (acceptedGood entries remaining accepted) ≤ remaining := by
  exact (gcds_sum_le_rounds_sum entries
    (acceptedGood entries remaining accepted)).trans
    (accepted_rabin_rounds_le_degree entries remaining accepted)

theorem accepted_rabin_squarings_le_degree (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    128 * roundsSum entries (acceptedGood entries remaining accepted) ≤
      128 * remaining :=
  Nat.mul_le_mul_left 128
    (accepted_rabin_rounds_le_degree entries remaining accepted)

end Cryptopals.PolynomialCertificateRabinWork63
