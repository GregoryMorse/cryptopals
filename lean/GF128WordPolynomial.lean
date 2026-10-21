import GF128PolynomialTrace
import GF128Power

/-! Word-coefficient polynomial arithmetic and its finite-field interpretation. -/
namespace Cryptopals.GF128WordPolynomial

open Polynomial

set_option maxRecDepth 10000

abbrev Word := GF128Bit.Word
abbrev Field := GF128Rabin.GCMField

noncomputable def denote : List Word → Polynomial Field
  | [] => 0
  | coefficient :: rest => C (GF128Rabin.wordToField coefficient) + X * denote rest

def addWords : List Word → List Word → List Word
  | [], right => right
  | left, [] => left
  | x :: xs, y :: ys => (x ^^^ y) :: addWords xs ys

theorem denote_addWords (left right : List Word) :
    denote (addWords left right) = denote left + denote right := by
  induction left generalizing right with
  | nil => simp [addWords, denote]
  | cons x xs inductionHypothesis =>
      cases right with
      | nil => simp [addWords, denote]
      | cons y ys =>
          simp only [addWords, denote, GF128Rabin.word_xor_refines_field,
            map_add, inductionHypothesis]
          ring

def scaleWords (factor : Word) : List Word → List Word
  | [] => []
  | value :: rest => GF128Bit.multiply factor value :: scaleWords factor rest

theorem denote_scaleWords (factor : Word) (value : List Word) :
    denote (scaleWords factor value) =
      C (GF128Rabin.wordToField factor) * denote value := by
  induction value with
  | nil => simp [denote, scaleWords]
  | cons x xs inductionHypothesis =>
      simp only [denote, scaleWords, GF128Rabin.word_multiply_refines_field,
        map_mul, inductionHypothesis]
      ring

def multiplyWords : List Word → List Word → List Word
  | [], _ => []
  | factor :: rest, right =>
      addWords (scaleWords factor right) (0 :: multiplyWords rest right)

theorem denote_multiplyWords (left right : List Word) :
    denote (multiplyWords left right) = denote left * denote right := by
  induction left with
  | nil => simp [multiplyWords, denote]
  | cons factor rest inductionHypothesis =>
      rw [multiplyWords, denote_addWords, denote_scaleWords, denote,
        inductionHypothesis]
      have zero : GF128Rabin.wordToField 0 = 0 :=
        (GF128Rabin.wordToField_eq_zero_iff 0).2 rfl
      simp only [denote, zero, map_zero, zero_add]
      ring

def trimWords : List Word → List Word
  | [] => []
  | coefficient :: rest =>
      let trimmed := trimWords rest
      if coefficient = 0 ∧ trimmed = [] then [] else coefficient :: trimmed

theorem denote_trimWords (value : List Word) :
    denote (trimWords value) = denote value := by
  induction value with
  | nil => rfl
  | cons coefficient rest inductionHypothesis =>
      simp only [trimWords]
      split_ifs with removed
      · obtain ⟨coefficientZero, trimmedEmpty⟩ := removed
        have restZero : denote rest = 0 := by
          rw [← inductionHypothesis, trimmedEmpty]
          rfl
        have zero : GF128Rabin.wordToField 0 = 0 :=
          (GF128Rabin.wordToField_eq_zero_iff 0).2 rfl
        simp only [denote, coefficientZero, restZero, mul_zero, add_zero]
        rw [zero, map_zero]
      · simp only [denote, inductionHypothesis]

def addCanonical (left right : List Word) : List Word :=
  trimWords (addWords left right)

theorem denote_addCanonical (left right : List Word) :
    denote (addCanonical left right) = denote left + denote right := by
  rw [addCanonical, denote_trimWords, denote_addWords]

def multiplyCanonical (left right : List Word) : List Word :=
  trimWords (multiplyWords left right)

theorem denote_multiplyCanonical (left right : List Word) :
    denote (multiplyCanonical left right) = denote left * denote right := by
  rw [multiplyCanonical, denote_trimWords, denote_multiplyWords]

def xorAt : List Word → Nat → Word → List Word
  | [], _, _ => []
  | current :: rest, 0, delta => (current ^^^ delta) :: rest
  | current :: rest, index + 1, delta => current :: xorAt rest index delta

theorem denote_xorAt (value : List Word) (index : Nat) (delta : Word)
    (inBounds : index < value.length) :
    denote (xorAt value index delta) =
      denote value + C (GF128Rabin.wordToField delta) * X ^ index := by
  induction value generalizing index with
  | nil => simp at inBounds
  | cons current rest inductionHypothesis =>
      cases index with
      | zero =>
          simp only [xorAt, denote, GF128Rabin.word_xor_refines_field,
            map_add, pow_zero, mul_one]
          ring
      | succ index =>
          have smaller : index < rest.length := by simpa using inBounds
          rw [xorAt, denote, inductionHypothesis index smaller, denote, pow_succ]
          ring

theorem length_xorAt (value : List Word) (index : Nat) (delta : Word) :
    (xorAt value index delta).length = value.length := by
  induction value generalizing index with
  | nil => rfl
  | cons current rest inductionHypothesis =>
      cases index with
      | zero => rfl
      | succ index => simp [xorAt, inductionHypothesis]

def xorRow (accumulator : List Word) (offset : Nat) (factor : Word) :
    List Word → List Word
  | [] => accumulator
  | coefficient :: rest =>
      xorRow (xorAt accumulator offset (GF128Bit.multiply factor coefficient))
        (offset + 1) factor rest

theorem length_xorRow (accumulator : List Word) (offset : Nat)
    (factor : Word) (row : List Word) :
    (xorRow accumulator offset factor row).length = accumulator.length := by
  induction row generalizing accumulator offset with
  | nil => rfl
  | cons coefficient rest inductionHypothesis =>
      rw [xorRow, inductionHypothesis, length_xorAt]

theorem denote_xorRow (accumulator : List Word) (offset : Nat)
    (factor : Word) (row : List Word)
    (inBounds : offset + row.length ≤ accumulator.length) :
    denote (xorRow accumulator offset factor row) =
      denote accumulator + C (GF128Rabin.wordToField factor) * X ^ offset * denote row := by
  induction row generalizing accumulator offset with
  | nil => simp [xorRow, denote]
  | cons coefficient rest inductionHypothesis =>
      have firstBound : offset < accumulator.length := by
        simp only [List.length_cons] at inBounds
        omega
      have remainingBound : offset + 1 + rest.length ≤
          (xorAt accumulator offset (GF128Bit.multiply factor coefficient)).length := by
        rw [length_xorAt]
        simp only [List.length_cons] at inBounds
        omega
      rw [xorRow, inductionHypothesis _ _ remainingBound,
        denote_xorAt accumulator offset _ firstBound,
        GF128Rabin.word_multiply_refines_field, map_mul, denote, pow_succ]
      ring

def xorRows (right : List Word) : List Word → Nat → List Word → List Word
  | accumulator, _, [] => accumulator
  | accumulator, offset, factor :: rest =>
      xorRows right (xorRow accumulator offset factor right) (offset + 1) rest

theorem length_xorRows (right accumulator left : List Word) (offset : Nat) :
    (xorRows right accumulator offset left).length = accumulator.length := by
  induction left generalizing accumulator offset with
  | nil => rfl
  | cons factor rest inductionHypothesis =>
      rw [xorRows, inductionHypothesis, length_xorRow]

theorem denote_xorRows (right accumulator left : List Word) (offset : Nat)
    (inBounds : offset + left.length + right.length ≤ accumulator.length + 1) :
    denote (xorRows right accumulator offset left) =
      denote accumulator + X ^ offset * denote left * denote right := by
  induction left generalizing accumulator offset with
  | nil => simp [xorRows, denote]
  | cons factor rest inductionHypothesis =>
      have rowBound : offset + right.length ≤ accumulator.length := by
        simp only [List.length_cons] at inBounds
        omega
      have remainingBound : offset + 1 + rest.length + right.length ≤
          (xorRow accumulator offset factor right).length + 1 := by
        rw [length_xorRow]
        simp only [List.length_cons] at inBounds
        omega
      rw [xorRows, inductionHypothesis _ _ remainingBound,
        denote_xorRow accumulator offset factor right rowBound, denote, pow_succ]
      ring

theorem denote_zero_replicate (count : Nat) :
    denote (List.replicate count (0 : Word)) = 0 := by
  have zero : GF128Rabin.wordToField 0 = 0 :=
    (GF128Rabin.wordToField_eq_zero_iff 0).2 rfl
  induction count with
  | zero => rfl
  | succ count inductionHypothesis =>
      rw [List.replicate_succ, denote, zero, map_zero, zero_add, inductionHypothesis, mul_zero]

def schoolbookMultiply : List Word → List Word → List Word
  | [], _ => []
  | _, [] => []
  | first :: rest, other :: tail =>
      trimWords (xorRows (other :: tail)
        (List.replicate ((first :: rest).length + (other :: tail).length - 1) 0)
        0 (first :: rest))

theorem denote_schoolbookMultiply (left right : List Word) :
    denote (schoolbookMultiply left right) = denote left * denote right := by
  cases left with
  | nil => simp [schoolbookMultiply, denote]
  | cons first rest =>
      cases right with
      | nil => simp [schoolbookMultiply, denote]
      | cons other tail =>
          have bound : 0 + (first :: rest).length + (other :: tail).length ≤
              (List.replicate
                ((first :: rest).length + (other :: tail).length - 1) (0 : Word)).length + 1 := by
            simp only [List.length_replicate, List.length_cons]
            omega
          rw [schoolbookMultiply, denote_trimWords,
            denote_xorRows (other :: tail) _ (first :: rest) 0 bound,
            denote_zero_replicate]
          simp

end Cryptopals.GF128WordPolynomial
