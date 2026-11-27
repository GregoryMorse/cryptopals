import PolynomialFinalSort63

set_option autoImplicit false
set_option Elab.async false

/-! A counted mirror of the executable final insertion sort. The counters
charge key comparisons and the list cons cells built by `insert`/`sort`;
the cost of constructing and comparing the keys is separate. -/
namespace Cryptopals.PolynomialFinalSortWork63

open GF128WordPolynomial GF128WordDivision
open PolynomialFinalSort63

abbrev Word := GF128Bit.Word
abbrev Entry := PolynomialNormalization63.Entry

structure Work where
  entries : List Entry
  comparisons : Nat
  consCells : Nat

def insertWithWork (entry : Entry) : List Entry → Work
  | [] => ⟨[entry], 0, 1⟩
  | head :: rest =>
      if key entry ≤ key head then ⟨entry :: head :: rest, 1, 2⟩
      else
        let tail := insertWithWork entry rest
        ⟨head :: tail.entries, tail.comparisons + 1, tail.consCells + 1⟩

theorem insert_with_work_result (entry : Entry) (entries : List Entry) :
    (insertWithWork entry entries).entries =
      PolynomialFinalSort63.insert entry entries := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      by_cases compared : key entry ≤ key head
      · simp [insertWithWork, PolynomialFinalSort63.insert, compared]
      · simp [insertWithWork, PolynomialFinalSort63.insert, compared, ih]

theorem insert_comparisons_le_length (entry : Entry) (entries : List Entry) :
    (insertWithWork entry entries).comparisons ≤ entries.length := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      by_cases compared : key entry ≤ key head
      · simp [insertWithWork, compared]
      · simp [insertWithWork, compared]
        omega

theorem insert_cons_eq_comparisons_add_one (entry : Entry) (entries : List Entry) :
    (insertWithWork entry entries).consCells =
      (insertWithWork entry entries).comparisons + 1 := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      by_cases compared : key entry ≤ key head
      · simp [insertWithWork, compared]
      · simp [insertWithWork, compared, ih, Nat.add_assoc]

def sortWithWork : List Entry → Work
  | [] => ⟨[], 0, 0⟩
  | head :: rest =>
      let tail := sortWithWork rest
      let inserted := insertWithWork head tail.entries
      ⟨inserted.entries,
        tail.comparisons + inserted.comparisons,
        tail.consCells + inserted.consCells⟩

theorem sort_with_work_result (entries : List Entry) :
    (sortWithWork entries).entries = sort entries := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      simp only [sortWithWork, sort]
      rw [insert_with_work_result, ih]

theorem sort_comparisons_le_square (entries : List Entry) :
    (sortWithWork entries).comparisons ≤ entries.length * entries.length := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      let tail := sortWithWork rest
      have tailLength : tail.entries.length = rest.length := by
        rw [sort_with_work_result]
        exact (sort_perm rest).length_eq
      have inserted := insert_comparisons_le_length head tail.entries
      rw [tailLength] at inserted
      have tailComparisons : tail.comparisons ≤ rest.length * rest.length := by
        simpa [tail] using ih
      change tail.comparisons +
          (insertWithWork head tail.entries).comparisons ≤
        (rest.length + 1) * (rest.length + 1)
      nlinarith

theorem sort_cons_eq_comparisons_add_length (entries : List Entry) :
    (sortWithWork entries).consCells =
      (sortWithWork entries).comparisons + entries.length := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      let tail := sortWithWork rest
      have inserted := insert_cons_eq_comparisons_add_one head tail.entries
      have tailCells : tail.consCells = tail.comparisons + rest.length := by
        simpa [tail] using ih
      change tail.consCells + (insertWithWork head tail.entries).consCells =
        tail.comparisons + (insertWithWork head tail.entries).comparisons +
          (rest.length + 1)
      omega

theorem sort_cons_le_square_add_length (entries : List Entry) :
    (sortWithWork entries).consCells ≤
      entries.length * entries.length + entries.length := by
  rw [sort_cons_eq_comparisons_add_length]
  exact Nat.add_le_add_right (sort_comparisons_le_square entries) _

def factorSortWork (value : List Word) (nonempty : trimWords value ≠ []) : Work :=
  sortWithWork (PolynomialNormalization63.factors value nonempty)

theorem factor_sort_work_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorSortWork value nonempty).entries =
      (factorNonzero value nonempty).entries := by
  simp only [factorSortWork, sort_with_work_result]
  rw [factorNonzero, PolynomialNormalization63.factorNonzero]

theorem factor_sort_comparisons_le_degree_square (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorSortWork value nonempty).comparisons ≤
      (denote value).natDegree * (denote value).natDegree := by
  have count := sort_comparisons_le_square
    (PolynomialNormalization63.factors value nonempty)
  have length := PolynomialNormalization63.factors_length_bound value nonempty
  have square : (PolynomialNormalization63.factors value nonempty).length *
      (PolynomialNormalization63.factors value nonempty).length ≤
      (denote value).natDegree * (denote value).natDegree :=
    (Nat.mul_le_mul_right _ length).trans (Nat.mul_le_mul_left _ length)
  exact count.trans square

theorem factor_sort_cons_le_degree_square_add_degree (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorSortWork value nonempty).consCells ≤
      (denote value).natDegree * (denote value).natDegree +
        (denote value).natDegree := by
  have bound := sort_cons_le_square_add_length
    (PolynomialNormalization63.factors value nonempty)
  have length := PolynomialNormalization63.factors_length_bound value nonempty
  have square : (PolynomialNormalization63.factors value nonempty).length *
      (PolynomialNormalization63.factors value nonempty).length ≤
      (denote value).natDegree * (denote value).natDegree :=
    (Nat.mul_le_mul_right _ length).trans (Nat.mul_le_mul_left _ length)
  exact bound.trans (Nat.add_le_add square length)

end Cryptopals.PolynomialFinalSortWork63
