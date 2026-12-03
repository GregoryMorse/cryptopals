import PolynomialManualLexWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! The Python/C# manual route inserts into an array-backed list. Model
the number of key comparisons and entries shifted at the same insertion
positions as the checked Lean final sort. -/
namespace Cryptopals.PolynomialManualArraySortBitWork63

open GF128WordPolynomial GF128WordDivision
open PolynomialFinalSort63

abbrev Word := GF128Bit.Word
abbrev Entry := PolynomialNormalization63.Entry

structure Work where
  entries : List Entry
  comparisons : Nat
  shifted : Nat

def insertWithArrayWork (entry : Entry) : List Entry → Work
  | [] => ⟨[entry], 0, 0⟩
  | head :: rest =>
      if key entry ≤ key head then
        ⟨entry :: head :: rest, 1, (head :: rest).length⟩
      else
        let tail := insertWithArrayWork entry rest
        ⟨head :: tail.entries, tail.comparisons + 1, tail.shifted⟩

theorem insert_result (entry : Entry) (entries : List Entry) :
    (insertWithArrayWork entry entries).entries =
      PolynomialFinalSort63.insert entry entries := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      by_cases compared : key entry ≤ key head
      · simp [insertWithArrayWork, PolynomialFinalSort63.insert, compared]
      · simp [insertWithArrayWork, PolynomialFinalSort63.insert, compared, ih]

theorem insert_comparisons_le (entry : Entry) (entries : List Entry) :
    (insertWithArrayWork entry entries).comparisons ≤ entries.length := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      by_cases compared : key entry ≤ key head
      · simp [insertWithArrayWork, compared]
      · simp [insertWithArrayWork, compared]
        omega

theorem insert_shifted_le (entry : Entry) (entries : List Entry) :
    (insertWithArrayWork entry entries).shifted ≤ entries.length := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      by_cases compared : key entry ≤ key head
      · simp [insertWithArrayWork, compared]
      · simp [insertWithArrayWork, compared]
        omega

def sortWithArrayWork : List Entry → Work
  | [] => ⟨[], 0, 0⟩
  | head :: rest =>
      let tail := sortWithArrayWork rest
      let inserted := insertWithArrayWork head tail.entries
      ⟨inserted.entries,
        tail.comparisons + inserted.comparisons,
        tail.shifted + inserted.shifted⟩

theorem sort_result (entries : List Entry) :
    (sortWithArrayWork entries).entries =
      PolynomialFinalSort63.sort entries := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      simp only [sortWithArrayWork, PolynomialFinalSort63.sort]
      rw [insert_result, ih]

theorem sort_length (entries : List Entry) :
    (sortWithArrayWork entries).entries.length = entries.length := by
  rw [sort_result]
  exact (PolynomialFinalSort63.sort_perm entries).length_eq

theorem sort_comparisons_le_square (entries : List Entry) :
    (sortWithArrayWork entries).comparisons ≤
      entries.length * entries.length := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      let tail := sortWithArrayWork rest
      have tailLength : tail.entries.length = rest.length :=
        sort_length rest
      have inserted := insert_comparisons_le head tail.entries
      rw [tailLength] at inserted
      have tailCost : tail.comparisons ≤ rest.length * rest.length := by
        simpa [tail] using ih
      change tail.comparisons +
          (insertWithArrayWork head tail.entries).comparisons ≤
        (rest.length + 1) * (rest.length + 1)
      nlinarith

theorem sort_shifted_le_square (entries : List Entry) :
    (sortWithArrayWork entries).shifted ≤
      entries.length * entries.length := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      let tail := sortWithArrayWork rest
      have tailLength : tail.entries.length = rest.length :=
        sort_length rest
      have inserted := insert_shifted_le head tail.entries
      rw [tailLength] at inserted
      have tailCost : tail.shifted ≤ rest.length * rest.length := by
        simpa [tail] using ih
      change tail.shifted +
          (insertWithArrayWork head tail.entries).shifted ≤
        (rest.length + 1) * (rest.length + 1)
      nlinarith

/-- Conservative bit budget: at most 1024 bit positions to inspect one
degree-four factor key or move its bounded entry payload. -/
def arraySortBitCharge (entries : List Entry) : Nat :=
  1024 * ((sortWithArrayWork entries).comparisons +
    (sortWithArrayWork entries).shifted)

theorem array_sort_bit_charge_le_square (entries : List Entry) :
    arraySortBitCharge entries ≤
      2048 * (entries.length * entries.length) := by
  unfold arraySortBitCharge
  have compared := sort_comparisons_le_square entries
  have shifted := sort_shifted_le_square entries
  omega

def factorArraySortBitCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  arraySortBitCharge (PolynomialNormalization63.factors value nonempty)

theorem chosen_factor_array_sort_bit_cap (value : List Word)
    (nonempty : trimWords value ≠ [])
    (degreeBound : (denote value).natDegree ≤ 4) :
    factorArraySortBitCharge value nonempty ≤ 32768 := by
  let entries := PolynomialNormalization63.factors value nonempty
  have count : entries.length ≤ 4 :=
    (PolynomialNormalization63.factors_length_bound value nonempty).trans
      degreeBound
  have square : entries.length * entries.length ≤ 16 := by
    nlinarith
  have work := array_sort_bit_charge_le_square entries
  unfold factorArraySortBitCharge
  exact work.trans (Nat.mul_le_mul_left 2048 square)


/-- The full final-sort charge also pays for every visited 128-bit key
component and every source-shaped key-building step. The array term pays
for comparisons and entry shifts, so overlap is intentionally charged twice. -/
def factorFullSortBitCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  factorArraySortBitCharge value nonempty +
    128 * (PolynomialManualLexWork63.sortScan
      (PolynomialNormalization63.factors value nonempty) +
      PolynomialManualLexWork63.sortBuildWork
        (PolynomialNormalization63.factors value nonempty))

theorem chosen_factor_full_sort_bit_cap (value : List Word)
    (nonempty : trimWords value ≠ [])
    (degreeBound : (denote value).natDegree ≤ 4) :
    factorFullSortBitCharge value nonempty ≤ 94208 := by
  let degree := (denote value).natDegree
  have keySteps := PolynomialManualLexWork63.factor_sort_scan_and_build_le_degree_bound
    value nonempty
  have degreeSmall : degree ≤ 4 := degreeBound
  have keyWidth : 5 * (degree + 2) ≤ 30 := by omega
  have factorCount : degree * degree ≤ 16 := by nlinarith
  have combined : (5 * (degree + 2)) * (degree * degree) ≤ 480 := by
    calc
      _ ≤ 30 * 16 := Nat.mul_le_mul keyWidth factorCount
      _ = 480 := by decide
  have keyCap : PolynomialManualLexWork63.sortScan
        (PolynomialNormalization63.factors value nonempty) +
      PolynomialManualLexWork63.sortBuildWork
        (PolynomialNormalization63.factors value nonempty) ≤ 480 :=
    keySteps.trans combined
  have arrayCap := chosen_factor_array_sort_bit_cap value nonempty degreeBound
  unfold factorFullSortBitCharge
  omega
end Cryptopals.PolynomialManualArraySortBitWork63