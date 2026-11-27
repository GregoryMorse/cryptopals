import PolynomialPublicFactorHostWork63

set_option autoImplicit false
set_option Elab.async false

/-! Count the list scan, branch, first-coefficient read and possible output
cell for each word-factor root tested by the executable readout. -/
namespace Cryptopals.PolynomialWordRootReadoutWork63

open GF128WordPolynomial GF128WordDivision
open PolynomialWordRootReadout63 PolynomialPublicFactorHostWork63
open PolynomialPublicFactorSortedWork63

abbrev Word := GF128Bit.Word
abbrev Entry := PolynomialNormalization63.Entry

def rootsWithWork : List Entry → List (Word × Nat) × Nat
  | [] => ([], 0)
  | entry :: rest =>
      let tail := rootsWithWork rest
      let found := (linearRootWord entry.1).map fun root => (root, entry.2)
      (match found with
       | none => tail.1
       | some root => root :: tail.1,
       entry.1.length + 3 + tail.2)

theorem roots_with_work_result (entries : List Entry) :
    (rootsWithWork entries).1 =
      entries.filterMap (fun entry =>
        (linearRootWord entry.1).map fun root => (root, entry.2)) := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      cases found : linearRootWord entry.1 with
      | none => simp [rootsWithWork, found, ih]
      | some root => simp [rootsWithWork, found, ih]

theorem roots_with_work_le (entries : List Entry) (width : Nat)
    (allWidth : ∀ entry ∈ entries, entry.1.length ≤ width) :
    (rootsWithWork entries).2 ≤ entries.length * (width + 3) := by
  induction entries with
  | nil => simp [rootsWithWork]
  | cons entry rest ih =>
      have head := allWidth entry List.mem_cons_self
      have tail := ih (fun later member =>
        allWidth later (List.mem_cons_of_mem entry member))
      simp only [rootsWithWork, List.length_cons, Nat.succ_mul]
      omega

def acceptedRootWork (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  (rootsWithWork
    (PolynomialFinalSort63.factorNonzero value nonempty).entries).2

theorem accepted_root_work_le_degree (value : List Word)
    (nonempty : trimWords value ≠ []) :
    acceptedRootWork value nonempty ≤
      (denote value).natDegree * ((denote value).natDegree + 4) := by
  let entries := (PolynomialFinalSort63.factorNonzero value nonempty).entries
  let degree := (denote value).natDegree
  have widths : ∀ entry ∈ entries, entry.1.length ≤ degree + 1 := by
    intro entry member
    have unsorted : entry ∈ PolynomialNormalization63.factors value nonempty :=
      (PolynomialFinalSort63.factor_permutation value nonempty).mem_iff.mp member
    have bound := PolynomialPublicDdfSquareWork63.member_length_le_weight_add_one
      (PolynomialNormalization63.factors value nonempty)
      (PolynomialNormalization63.factors_good value nonempty)
      entry unsorted
    rw [PolynomialNormalization63.factors_weight value nonempty] at bound
    exact bound
  have first := roots_with_work_le entries (degree + 1) widths
  have length : entries.length ≤ degree := by
    rw [(PolynomialFinalSort63.factor_permutation value nonempty).length_eq]
    exact PolynomialNormalization63.factors_length_bound value nonempty
  unfold acceptedRootWork
  exact first.trans (Nat.mul_le_mul_right _ length)

theorem accepted_roots_with_work_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (rootsWithWork
      (PolynomialFinalSort63.factorNonzero value nonempty).entries).1 =
      rootsOfResultWord
        (PolynomialFinalSort63.factorNonzero value nonempty) :=
  roots_with_work_result _

noncomputable def factorSortHostRootCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  factorSortHostCharge value nonempty + acceptedRootWork value nonempty

def factorSortHostRootCap (length degree : Nat) : Nat :=
  factorSortHostCap length degree + degree * (degree + 4)

theorem factor_sort_host_root_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    factorSortHostRootCharge value nonempty ≤
      factorSortHostRootCap value.length (denote value).natDegree := by
  unfold factorSortHostRootCharge factorSortHostRootCap
  exact Nat.add_le_add
    (factor_sort_host_charge_le value nonempty)
    (accepted_root_work_le_degree value nonempty)

end Cryptopals.PolynomialWordRootReadoutWork63
