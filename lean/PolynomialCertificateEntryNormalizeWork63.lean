import PolynomialCertificateBudgetBridge63
import GF128WordMonicBitWork63

set_option autoImplicit false
set_option Elab.async false

/-! A conservative bit-position charge for the accepted certificate's repeated
factor normalization.  `entryCheck` trims and tests monicity, then
`irreducibleWords` trims and normalizes again.  A monic normalization has an
initial and a final trim, so six trims and two field inversions/scalings are
charged per accepted entry.  The two list equality tests and two last-word
walks are charged separately.  This module does not claim that the remaining
checked-route operations are covered. -/
namespace Cryptopals.PolynomialCertificateEntryNormalizeWork63

open GF128WordPolynomial PolynomialPostcondition63
open GF128WordMonicBitWork63 SquareFreeDegreeBudget63

abbrev Entry := SquareFreeSource63.Entry

def entryNormalizationCharge (entry : Entry) : Nat :=
  let length := entry.1.length
  2 * (monicWordsWithBitWork entry.1).bitCharge +
    6 * (130 * length + 1) +
    2 * (129 * length + 1) +
    2 * (length + 1)

def normalizationCharge : List Entry → Nat
  | [] => 0
  | entry :: rest => entryNormalizationCharge entry + normalizationCharge rest

def entryNormalizationCap (degree : Nat) : Nat :=
  2 * ((degree + 1 + 256) * (770 * 128)) +
    6 * (130 * (degree + 1) + 1) +
    2 * (129 * (degree + 1) + 1) +
    2 * (degree + 2)

theorem entry_normalization_charge_le (entry : Entry) (degree : Nat)
    (length : entry.1.length ≤ degree + 1) :
    entryNormalizationCharge entry ≤ entryNormalizationCap degree := by
  have monic := monic_bit_charge_le_length entry.1
  unfold entryNormalizationCharge entryNormalizationCap
  dsimp only
  omega

theorem entry_degree_le_weight (entries : List Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (entry : Entry) (member : entry ∈ entries) :
    entry.1.length - 1 ≤ weight entries := by
  induction entries with
  | nil => simp at member
  | cons head rest ih =>
    have first := good head List.mem_cons_self
    have later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
      fun e mem => good e (List.mem_cons_of_mem _ mem)
    rcases List.mem_cons.mp member with same | tail
    · subst entry
      have positive : 1 ≤ head.2 := first.2.2.2.2
      have weighted : head.1.length - 1 ≤
          head.2 * (head.1.length - 1) := by
        calc
          _ = 1 * (head.1.length - 1) := by simp
          _ ≤ head.2 * (head.1.length - 1) :=
            Nat.mul_le_mul_right _ positive
      simp only [weight]
      omega
    · have bounded := ih later tail
      simp only [weight]
      omega

theorem normalization_charge_le_count (entries : List Entry) (degree : Nat)
    (length : ∀ entry ∈ entries, entry.1.length ≤ degree + 1) :
    normalizationCharge entries ≤ entries.length * entryNormalizationCap degree := by
  induction entries with
  | nil => simp [normalizationCharge]
  | cons head rest ih =>
    have first := entry_normalization_charge_le head degree
      (length head List.mem_cons_self)
    have later : ∀ entry ∈ rest, entry.1.length ≤ degree + 1 :=
      fun entry mem => length entry (List.mem_cons_of_mem _ mem)
    have tail := ih later
    simp only [normalizationCharge, List.length_cons]
    calc
      _ ≤ entryNormalizationCap degree +
          rest.length * entryNormalizationCap degree := Nat.add_le_add first tail
      _ = (rest.length + 1) * entryNormalizationCap degree := by ring

theorem accepted_normalization_charge_le (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    normalizationCharge entries ≤
      remaining * entryNormalizationCap remaining := by
  have properties := budget_check_sound entries remaining accepted
  have length : ∀ entry ∈ entries, entry.1.length ≤ remaining + 1 := by
    intro entry member
    have bounded := entry_degree_le_weight entries
      (fun e mem => (properties.1 e mem).1) entry member
    rw [properties.2] at bounded
    omega
  have count := length_le_weight entries (fun e mem => (properties.1 e mem).1)
  rw [properties.2] at count
  exact (normalization_charge_le_count entries remaining length).trans
    (Nat.mul_le_mul_right _ count)

/-- Execute the same entry checks, remaining-budget updates and early-exit
branches as `budgetCheck`, recording the normalization charge only for
entries actually visited. The terminal zero test costs one cell. -/
def budgetCheckWithNormalization : List Entry → Nat → Bool × Nat
  | [], remaining => (decide (remaining = 0), 1)
  | entry :: rest, remaining =>
      if entryCheck entry remaining then
        let later := budgetCheckWithNormalization rest
          (remaining - entry.2 * (entry.1.length - 1))
        (later.1, entryNormalizationCharge entry + later.2)
      else (false, entryNormalizationCharge entry)

theorem budget_check_with_normalization_result (entries : List Entry)
    (remaining : Nat) :
    (budgetCheckWithNormalization entries remaining).1 =
      budgetCheck entries remaining := by
  induction entries generalizing remaining with
  | nil => rfl
  | cons entry rest ih =>
    simp only [budgetCheckWithNormalization, budgetCheck]
    split
    · simpa only using ih (remaining - entry.2 * (entry.1.length - 1))
    · rfl

theorem accepted_budget_check_trace (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    budgetCheckWithNormalization entries remaining =
      (true, normalizationCharge entries + 1) := by
  induction entries generalizing remaining with
  | nil =>
    simp only [budgetCheck] at accepted
    simp [budgetCheckWithNormalization, normalizationCharge, accepted]
  | cons entry rest ih =>
    simp only [budgetCheck] at accepted
    split at accepted
    · rename_i head
      have tail := ih _ accepted
      simp [budgetCheckWithNormalization, head, normalizationCharge, tail,
        Nat.add_assoc]
    · cases accepted

theorem accepted_budget_check_trace_cap (entries : List Entry)
    (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    (budgetCheckWithNormalization entries remaining).2 ≤
      remaining * entryNormalizationCap remaining + 1 := by
  rw [accepted_budget_check_trace entries remaining accepted]
  exact Nat.add_le_add_right
    (accepted_normalization_charge_le entries remaining accepted) 1

end Cryptopals.PolynomialCertificateEntryNormalizeWork63
