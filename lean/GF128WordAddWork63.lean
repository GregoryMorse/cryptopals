import GF128WordPolynomial

set_option autoImplicit false

/-! Source-shaped list-cell and coefficient-XOR counts for manual polynomial
addition. The work route uses no library polynomial addition. -/
namespace Cryptopals.GF128WordAddWork63

open GF128WordPolynomial

abbrev Word := GF128Bit.Word

structure AddWork where
  result : List Word
  cells : Nat
  xors : Nat

def addWordsWithWork : List Word → List Word → AddWork
  | [], right => ⟨right, 0, 0⟩
  | left, [] => ⟨left, 0, 0⟩
  | x :: xs, y :: ys =>
      let later := addWordsWithWork xs ys
      ⟨(x ^^^ y) :: later.result, 2 + later.cells, 1 + later.xors⟩

theorem add_words_work_result (left right : List Word) :
    (addWordsWithWork left right).result = addWords left right := by
  induction left generalizing right with
  | nil => rfl
  | cons x rest ih =>
      cases right with
      | nil => rfl
      | cons y tail => simp only [addWordsWithWork, addWords, ih]

theorem add_words_xors_le_right (left right : List Word) :
    (addWordsWithWork left right).xors ≤ right.length := by
  induction left generalizing right with
  | nil => simp [addWordsWithWork]
  | cons x rest ih =>
      cases right with
      | nil => simp [addWordsWithWork]
      | cons y tail =>
          have later := ih tail
          simp only [addWordsWithWork, List.length_cons]
          omega

theorem add_words_cells_le_right (left right : List Word) :
    (addWordsWithWork left right).cells ≤ 2 * right.length := by
  induction left generalizing right with
  | nil => simp [addWordsWithWork]
  | cons x rest ih =>
      cases right with
      | nil => simp [addWordsWithWork]
      | cons y tail =>
          have later := ih tail
          simp only [addWordsWithWork, List.length_cons]
          omega

theorem add_words_bit_xors_le_right (left right : List Word) :
    128 * (addWordsWithWork left right).xors ≤ 128 * right.length :=
  Nat.mul_le_mul_left 128 (add_words_xors_le_right left right)

end Cryptopals.GF128WordAddWork63
