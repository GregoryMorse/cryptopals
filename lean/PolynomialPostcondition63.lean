import RabinSource63

set_option autoImplicit false

/-! The public source postcondition: leading scalar, shrinking degree
budget, canonical/monic factors, manual Rabin screens and exact manual
reconstruction. Both acceptance soundness and computed-result acceptance
are proved; no successful validator is a premise of factorization. -/
namespace Cryptopals.PolynomialPostcondition63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordGCD GF128WordSquareFree
open PolynomialWordCanonical PolynomialNormalization63

abbrev Word := GF128Bit.Word
abbrev Entry := PolynomialNormalization63.Entry

theorem monic_fixed (value : List Word) (nonempty : trimWords value ≠ []) (canonical : trimWords value = value)
    (monic : (denote value).Monic) : monicWords value = value := by
  have associated := dvd_dvd_iff_associated.mp (monicWords_associated value nonempty)
  have represents := Polynomial.eq_of_monic_of_associated monic (monicWords_is_monic value nonempty) associated
  exact canonical_injective _ _ (monicWords_canonical value) canonical represents.symm

def irreducibleWords (value : List Word) : Bool :=
  if empty : trimWords value = [] then false else RabinSource63.isIrreducible (normalized value empty)

theorem irreducible_words_iff (value : List Word) : irreducibleWords value = true ↔ Irreducible (denote value) := by
  rw [irreducibleWords]
  split
  · rename_i empty
    have zero := (denote_zero_iff value).mpr empty
    simp only [Bool.false_eq_true, zero, not_irreducible_zero]
  · rename_i nonempty
    rw [RabinSource63.irreducible_iff]
    have associated := dvd_dvd_iff_associated.mp (monicWords_associated value nonempty)
    exact associated.irreducible_iff.symm

def entryCheck (entry : Entry) (remaining : Nat) : Bool :=
  decide (0 < entry.2 ∧ 0 < entry.1.length - 1 ∧ entry.2 ≤ remaining / (entry.1.length - 1) ∧
    trimWords entry.1 = entry.1 ∧ monicWords entry.1 = entry.1) && irreducibleWords entry.1

theorem entry_check_sound (entry : Entry) (remaining : Nat) (accepted : entryCheck entry remaining = true) :
    (SquareFreeSource63.Good entry ∧ Irreducible (denote entry.1)) ∧ entry.2 * (entry.1.length - 1) ≤ remaining := by
  rw [entryCheck, Bool.and_eq_true, decide_eq_true_eq, irreducible_words_iff] at accepted
  obtain ⟨⟨multiplicityPositive, degreePositive, budget, canonical, monic⟩, irreducible⟩ := accepted
  have nonempty : trimWords entry.1 ≠ [] := by rw [canonical]; intro empty; simp only [empty, List.length_nil] at degreePositive; omega
  have factorMonic := monicWords_is_monic entry.1 nonempty
  rw [monic] at factorMonic
  have length := canonical_length_eq_degree_add_one entry.1 nonempty
  rw [canonical] at length
  refine ⟨⟨⟨factorMonic, canonical, irreducible.squarefree, by omega, multiplicityPositive⟩, irreducible⟩, ?_⟩
  exact (Nat.le_div_iff_mul_le degreePositive).mp budget

theorem entry_check_complete (entry : Entry) (remaining : Nat)
    (good : SquareFreeSource63.Good entry) (irreducible : Irreducible (denote entry.1))
    (budget : entry.2 * (entry.1.length - 1) ≤ remaining) : entryCheck entry remaining = true := by
  have nonempty := trimWords_nonempty_of_denote_nonzero _ good.1.ne_zero
  have length := SquareFreeDegreeBudget63.entry_length entry good
  have positive : 0 < entry.1.length - 1 := by have := good.2.2.2.1; omega
  rw [entryCheck, Bool.and_eq_true, decide_eq_true_eq, irreducible_words_iff]
  exact ⟨⟨good.2.2.2.2, positive, (Nat.le_div_iff_mul_le positive).mpr budget,
    good.2.1, monic_fixed entry.1 nonempty good.2.1 good.1⟩, irreducible⟩

def budgetCheck : List Entry → Nat → Bool
  | [], remaining => decide (remaining = 0)
  | entry :: rest, remaining =>
      if entryCheck entry remaining then budgetCheck rest (remaining - entry.2 * (entry.1.length - 1)) else false

theorem budget_check_sound (entries : List Entry) (remaining : Nat) (accepted : budgetCheck entries remaining = true) :
    (∀ entry ∈ entries, SquareFreeSource63.Good entry ∧ Irreducible (denote entry.1)) ∧
      SquareFreeDegreeBudget63.weight entries = remaining := by
  induction entries generalizing remaining with
  | nil =>
    have zero : remaining = 0 := by simpa only [budgetCheck, decide_eq_true_eq] using accepted
    exact ⟨by simp, zero.symm⟩
  | cons entry rest ih =>
    rw [budgetCheck] at accepted
    split at accepted
    · rename_i current
      have first := entry_check_sound entry remaining current
      obtain ⟨later, total⟩ := ih _ accepted
      refine ⟨?_, ?_⟩
      · intro candidate member
        rcases List.mem_cons.mp member with same | tail
        · subst candidate; exact first.1
        · exact later candidate tail
      · rw [SquareFreeDegreeBudget63.weight]
        omega
    · cases accepted

theorem budget_check_complete (entries : List Entry) (remaining : Nat)
    (quality : ∀ entry ∈ entries, SquareFreeSource63.Good entry ∧ Irreducible (denote entry.1))
    (weight : SquareFreeDegreeBudget63.weight entries = remaining) : budgetCheck entries remaining = true := by
  induction entries generalizing remaining with
  | nil => simp only [SquareFreeDegreeBudget63.weight] at weight; simp only [budgetCheck, ← weight, decide_true]
  | cons entry rest ih =>
    have first := quality entry List.mem_cons_self
    have budget : entry.2 * (entry.1.length - 1) ≤ remaining := by rw [← weight, SquareFreeDegreeBudget63.weight]; omega
    have valid := entry_check_complete entry remaining first.1 first.2 budget
    rw [budgetCheck]
    simp only [valid, ite_true]
    apply ih
    · exact fun candidate member => quality candidate (List.mem_cons_of_mem _ member)
    · rw [SquareFreeDegreeBudget63.weight] at weight
      omega

theorem budget_check_iff (entries : List Entry) (remaining : Nat) : budgetCheck entries remaining = true ↔
    (∀ entry ∈ entries, SquareFreeSource63.Good entry ∧ Irreducible (denote entry.1)) ∧ SquareFreeDegreeBudget63.weight entries = remaining :=
  ⟨budget_check_sound entries remaining, fun valid => budget_check_complete entries remaining valid.1 valid.2⟩

def certificate (value : List Word) (result : Result) : Bool :=
  if nonempty : trimWords value ≠ [] then
    decide (result.leading = (trimWords value).getLast nonempty) &&
      budgetCheck result.entries ((trimWords value).length - 1) && decide (reconstruct result = trimWords value)
  else false

theorem weight_perm {left right : List Entry} (permutation : left.Perm right) :
    SquareFreeDegreeBudget63.weight left = SquareFreeDegreeBudget63.weight right := by
  induction permutation with
  | nil => rfl
  | cons entry _ ih => simp only [SquareFreeDegreeBudget63.weight, ih]
  | swap first second rest => simp only [SquareFreeDegreeBudget63.weight]; omega
  | trans _ _ first second => exact first.trans second

theorem input_degree (value : List Word) (nonempty : trimWords value ≠ []) :
    (trimWords value).length - 1 = (denote value).natDegree := by
  have length := canonical_length_eq_degree_add_one value nonempty
  rw [denote_trimWords] at length
  omega

theorem computed_certificate (value : List Word) (nonempty : trimWords value ≠ []) :
    certificate value (PolynomialFinalSort63.factorNonzero value nonempty) = true := by
  rw [certificate]
  split
  · rw [Bool.and_eq_true, Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq]
    refine ⟨⟨?_, ?_⟩, PolynomialFinalSort63.factor_reconstruction value nonempty⟩
    · rw [PolynomialFinalSort63.factorNonzero, PolynomialNormalization63.factorNonzero]
    · apply budget_check_complete
      · intro entry member
        exact ⟨PolynomialFinalSort63.factor_good value nonempty entry member,
          (PolynomialFinalSort63.factor_irreducible value nonempty entry member).1⟩
      · rw [weight_perm (PolynomialFinalSort63.factor_permutation value nonempty), factors_weight value nonempty, input_degree value nonempty]
  · contradiction

theorem certificate_sound (value : List Word) (result : Result) (accepted : certificate value result = true) :
    denote value ≠ 0 ∧ reconstruct result = trimWords value ∧
      (∀ entry ∈ result.entries, SquareFreeSource63.Good entry ∧ Irreducible (denote entry.1)) ∧
        SquareFreeDegreeBudget63.weight result.entries = (denote value).natDegree := by
  rw [certificate] at accepted
  split at accepted
  · rename_i nonempty
    rw [Bool.and_eq_true, Bool.and_eq_true, decide_eq_true_eq, decide_eq_true_eq] at accepted
    have quality := budget_check_sound result.entries _ accepted.1.2
    exact ⟨denote_nonzero_of_trim_nonempty _ nonempty, accepted.2, quality.1, quality.2.trans (input_degree value nonempty)⟩
  · cases accepted

def factor (value : List Word) : Option Result :=
  (PolynomialFinalSort63.checked value).bind fun result => if certificate value result then some result else none

theorem factor_accepts (value : List Word) (nonempty : trimWords value ≠ []) :
    factor value = some (PolynomialFinalSort63.factorNonzero value nonempty) := by
  rw [factor, PolynomialFinalSort63.checked_accepts value nonempty]
  simp only [Option.bind_some, computed_certificate, ite_true]

theorem factor_rejects_iff (value : List Word) : factor value = none ↔ denote value = 0 := by
  by_cases nonempty : trimWords value ≠ []
  · rw [factor_accepts value nonempty]
    simp only [Option.some_ne_none, false_iff]
    exact denote_nonzero_of_trim_nonempty _ nonempty
  · have zero := (denote_zero_iff value).mpr (not_not.mp nonempty)
    rw [factor, (PolynomialFinalSort63.checked_rejects_iff value).mpr zero]
    simp only [Option.bind_none, zero]

theorem certificate_trim (value : List Word) (result : Result) : certificate (trimWords value) result = certificate value result := by
  unfold certificate
  simp only [trimWords_idempotent]

def csharpCertificate (value : List Word) (result : Result) : Bool := decide (trimWords value = value) && certificate value result

theorem csharp_certificate_iff (value : List Word) (result : Result) : csharpCertificate value result = true ↔
    trimWords value = value ∧ certificate value result = true := by
  rw [csharpCertificate, Bool.and_eq_true, decide_eq_true_eq]

theorem computed_csharp_certificate (value : List Word) (nonempty : trimWords value ≠ []) :
    csharpCertificate (trimWords value) (PolynomialFinalSort63.factorNonzero value nonempty) = true := by
  rw [csharp_certificate_iff]
  exact ⟨trimWords_idempotent value, by rw [certificate_trim]; exact computed_certificate value nonempty⟩

theorem factor_constant (value : List Word) (nonempty : trimWords value ≠ []) (constant : (denote value).natDegree = 0) :
    factor value = some ⟨(trimWords value).getLast nonempty, []⟩ := by
  rw [factor_accepts value nonempty, PolynomialFinalSort63.factorNonzero, PolynomialNormalization63.factorNonzero,
    factors_constant value nonempty constant, PolynomialFinalSort63.sort]

theorem complete_nonzero (value : List Word) (nonempty : trimWords value ≠ []) :
    ∃ result, factor value = some result ∧ certificate value result = true ∧ reconstruct result = trimWords value ∧
      (∀ entry ∈ result.entries, SquareFreeSource63.Good entry ∧ Irreducible (denote entry.1) ∧
        multiplicity (denote entry.1) (denote value) = entry.2) ∧
      result.entries.Pairwise (fun left right => PolynomialHexOrder63.ordinalKey left.1 ≤ PolynomialHexOrder63.ordinalKey right.1) ∧
      result.entries.Pairwise (fun left right => PolynomialHexOrder63.pythonKey left.1 ≤ PolynomialHexOrder63.pythonKey right.1) := by
  refine ⟨PolynomialFinalSort63.factorNonzero value nonempty, factor_accepts value nonempty,
    computed_certificate value nonempty, PolynomialFinalSort63.factor_reconstruction value nonempty, ?_,
    PolynomialFinalSort63.factor_ordinal_ordered value nonempty, PolynomialFinalSort63.factor_python_ordered value nonempty⟩
  intro entry member
  exact ⟨PolynomialFinalSort63.factor_good value nonempty entry member,
    (PolynomialFinalSort63.factor_irreducible value nonempty entry member).1,
    PolynomialMultiplicity63.output_multiplicity_nat value nonempty entry member⟩

end Cryptopals.PolynomialPostcondition63
