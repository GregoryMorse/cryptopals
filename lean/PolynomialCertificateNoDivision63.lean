import PolynomialPublicCertificateAccount63
import PolynomialCertificateWork63

set_option autoImplicit false
set_option Elab.async false

/-! An executable division-free arithmetic route for the public factor
budget predicate. The repeated-addition product is proved equal to the
original quotient-form predicate of the formal certificate model. -/
namespace Cryptopals.PolynomialCertificateNoDivision63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open PolynomialPostcondition63

abbrev Word := GF128Bit.Word
abbrev Entry := PolynomialNormalization63.Entry

def mulByAddition (degree : Nat) : Nat → Nat
  | 0 => 0
  | multiplicity + 1 => mulByAddition degree multiplicity + degree

theorem mul_by_addition_eq (degree multiplicity : Nat) :
    mulByAddition degree multiplicity = multiplicity * degree := by
  induction multiplicity with
  | zero => simp [mulByAddition]
  | succ multiplicity ih =>
      simp only [mulByAddition, Nat.succ_mul, ih]

theorem partial_mul_by_addition_le (degree multiplicity part bound : Nat)
    (within : part ≤ multiplicity)
    (budget : multiplicity * degree ≤ bound) :
    mulByAddition degree part ≤ bound := by
  rw [mul_by_addition_eq]
  exact (Nat.mul_le_mul_right degree within).trans budget

theorem degree_fits_degree_add_one_bits (degree : Nat) :
    degree < 2 ^ (degree + 1) := by
  induction degree with
  | zero => norm_num
  | succ degree ih =>
      have positive : 0 < 2 ^ (degree + 1) := by positivity
      calc
        degree + 1 ≤ 2 ^ (degree + 1) := by omega
        _ < 2 ^ (degree + 1 + 1) := by
          rw [pow_succ]
          omega

private def entryCheckNoDivProduct (entry : Entry) (remaining product : Nat) : Bool :=
  decide (0 < entry.2 ∧ 0 < entry.1.length - 1 ∧
    product ≤ remaining ∧
    trimWords entry.1 = entry.1 ∧ monicWords entry.1 = entry.1) &&
    irreducibleWords entry.1

def entryCheckNoDiv (entry : Entry) (remaining : Nat) : Bool :=
  entryCheckNoDivProduct entry remaining
    (mulByAddition (entry.1.length - 1) entry.2)

theorem entry_check_no_div_eq (entry : Entry) (remaining : Nat) :
    entryCheckNoDiv entry remaining = entryCheck entry remaining := by
  have budgetIff :
      (0 < entry.2 ∧ 0 < entry.1.length - 1 ∧
          mulByAddition (entry.1.length - 1) entry.2 ≤ remaining ∧
          trimWords entry.1 = entry.1 ∧ monicWords entry.1 = entry.1) ↔
        (0 < entry.2 ∧ 0 < entry.1.length - 1 ∧
          entry.2 ≤ remaining / (entry.1.length - 1) ∧
          trimWords entry.1 = entry.1 ∧ monicWords entry.1 = entry.1) := by
    constructor
    · intro ⟨positiveMultiplicity, positiveDegree, within, canonical, monic⟩
      rw [mul_by_addition_eq] at within
      exact ⟨positiveMultiplicity, positiveDegree,
        (Nat.le_div_iff_mul_le positiveDegree).mpr within,
        canonical, monic⟩
    · intro ⟨positiveMultiplicity, positiveDegree, within, canonical, monic⟩
      rw [mul_by_addition_eq]
      exact ⟨positiveMultiplicity, positiveDegree,
        (Nat.le_div_iff_mul_le positiveDegree).mp within,
        canonical, monic⟩
  simp only [entryCheckNoDiv, entryCheckNoDivProduct, entryCheck, budgetIff]

def budgetCheckNoDiv : List Entry → Nat → Bool
  | [], remaining => decide (remaining = 0)
  | entry :: rest, remaining =>
      let used := mulByAddition (entry.1.length - 1) entry.2
      if entryCheckNoDivProduct entry remaining used then
        budgetCheckNoDiv rest (remaining - used)
      else false

theorem budget_check_no_div_eq (entries : List Entry) (remaining : Nat) :
    budgetCheckNoDiv entries remaining = budgetCheck entries remaining := by
  induction entries generalizing remaining with
  | nil => rfl
  | cons entry rest ih =>
      have head : entryCheckNoDivProduct entry remaining
          (mulByAddition (entry.1.length - 1) entry.2) =
            entryCheck entry remaining :=
        entry_check_no_div_eq entry remaining
      rw [mul_by_addition_eq] at head
      simp only [budgetCheckNoDiv, budgetCheck, head,
        mul_by_addition_eq, ih]

theorem member_term_le_weight (entries : List Entry) (entry : Entry)
    (member : entry ∈ entries) :
    entry.2 * (entry.1.length - 1) ≤
      SquareFreeDegreeBudget63.weight entries := by
  induction entries with
  | nil => cases member
  | cons head rest ih =>
      rcases List.mem_cons.mp member with same | later
      · subst entry
        simp only [SquareFreeDegreeBudget63.weight]
        omega
      · have bound := ih later
        simp only [SquareFreeDegreeBudget63.weight]
        omega

theorem accepted_partial_product_le_degree (value : List Word)
    (nonempty : trimWords value ≠ []) (entry : Entry)
    (member : entry ∈
      (PolynomialFinalSort63.factorNonzero value nonempty).entries)
    (part : Nat) (within : part ≤ entry.2) :
    mulByAddition (entry.1.length - 1) part ≤
      (denote value).natDegree := by
  have accepted :=
    PolynomialCertificateBudgetBridge63.accepted_result_budget_check
      value nonempty
  have weight := (budget_check_sound _ _ accepted).2
  have term := member_term_le_weight _ entry member
  rw [weight] at term
  exact partial_mul_by_addition_le _ _ _ _ within term

theorem accepted_partial_product_fits_bits (value : List Word)
    (nonempty : trimWords value ≠ []) (entry : Entry)
    (member : entry ∈
      (PolynomialFinalSort63.factorNonzero value nonempty).entries)
    (part : Nat) (within : part ≤ entry.2) :
    mulByAddition (entry.1.length - 1) part <
      2 ^ ((denote value).natDegree + 1) :=
  (accepted_partial_product_le_degree value nonempty entry member part within).trans_lt
    (degree_fits_degree_add_one_bits _)

theorem next_remaining_fits_bits (remaining used degree : Nat)
    (within : remaining ≤ degree) :
    remaining - used < 2 ^ (degree + 1) :=
  ((Nat.sub_le remaining used).trans within).trans_lt
    (degree_fits_degree_add_one_bits degree)

def manualBudgetArithmeticWork : List Entry → Nat → Nat
  | [], _ => 0
  | entry :: rest, width =>
      (entry.2 + 2) * (width + 1) +
        manualBudgetArithmeticWork rest width

theorem manual_budget_arithmetic_work_eq (entries : List Entry)
    (width : Nat) :
    manualBudgetArithmeticWork entries width =
      (GF128HostCertificate63.reconstructionMultiplications entries +
        2 * entries.length) * (width + 1) := by
  induction entries with
  | nil => simp [manualBudgetArithmeticWork,
      GF128HostCertificate63.reconstructionMultiplications]
  | cons entry rest ih =>
      simp only [manualBudgetArithmeticWork,
        GF128HostCertificate63.reconstructionMultiplications,
        List.length_cons, ih]
      ring

noncomputable def acceptedManualBudgetArithmeticWork (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  manualBudgetArithmeticWork
    (PolynomialFinalSort63.factorNonzero value nonempty).entries
    (denote value).natDegree

theorem accepted_manual_budget_arithmetic_work_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    acceptedManualBudgetArithmeticWork value nonempty ≤
      ((denote value).natDegree + 2 * (denote value).natDegree) *
        ((denote value).natDegree + 1) := by
  let result := PolynomialFinalSort63.factorNonzero value nonempty
  let degree := (denote value).natDegree
  have multiplications :=
    PolynomialCertificateWork63.certified_reconstruction_work value result
      (computed_certificate value nonempty)
  have count : result.entries.length ≤ degree := by
    rw [(PolynomialFinalSort63.factor_permutation value nonempty).length_eq]
    exact PolynomialNormalization63.factors_length_bound value nonempty
  have sumBound := Nat.add_le_add multiplications
    (Nat.mul_le_mul_left 2 count)
  have total := Nat.mul_le_mul_right (degree + 1) sumBound
  unfold acceptedManualBudgetArithmeticWork
  rw [manual_budget_arithmetic_work_eq]
  exact total

def certificateNoDiv (value : List Word)
    (result : PolynomialNormalization63.Result) : Bool :=
  if nonempty : trimWords value ≠ [] then
    decide (result.leading = (trimWords value).getLast nonempty) &&
      budgetCheckNoDiv result.entries ((trimWords value).length - 1) &&
        decide (PolynomialNormalization63.reconstruct result = trimWords value)
  else false

theorem certificate_no_div_eq (value : List Word)
    (result : PolynomialNormalization63.Result) :
    certificateNoDiv value result = certificate value result := by
  simp only [certificateNoDiv, certificate, budget_check_no_div_eq]

def factorNoDiv (value : List Word) :
    Option PolynomialNormalization63.Result :=
  (PolynomialFinalSort63.checked value).bind fun result =>
    if certificateNoDiv value result then some result else none

theorem factor_no_div_eq (value : List Word) :
    factorNoDiv value = factor value := by
  simp only [factorNoDiv, factor, certificate_no_div_eq]

noncomputable def publicNoDivCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  PolynomialPublicCertificateAccount63.publicAccountedCharge value nonempty +
    acceptedManualBudgetArithmeticWork value nonempty

def publicNoDivCap (length degree : Nat) : Nat :=
  PolynomialPublicCertificateAccount63.publicAccountedCap length degree +
    (degree + 2 * degree) * (degree + 1)

theorem public_no_div_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    publicNoDivCharge value nonempty ≤
      publicNoDivCap value.length (denote value).natDegree := by
  unfold publicNoDivCharge publicNoDivCap
  exact Nat.add_le_add
    (PolynomialPublicCertificateAccount63.public_accounted_charge_le value
      nonempty)
    (accepted_manual_budget_arithmetic_work_le value nonempty)

end Cryptopals.PolynomialCertificateNoDivision63
