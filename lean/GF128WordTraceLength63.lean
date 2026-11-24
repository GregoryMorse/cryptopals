import GF128WordTrace

set_option autoImplicit false

namespace Cryptopals.GF128WordTraceLength63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open GF128WordTrace

abbrev Word := GF128Bit.Word

theorem trimWords_length_le (value : List Word) :
    (trimWords value).length ≤ value.length := by
  induction value with
  | nil => simp [trimWords]
  | cons coefficient rest inductionHypothesis =>
      simp only [trimWords]
      split
      · simp
      · simp
        omega

theorem addWords_length_le_max (left right : List Word) :
    (addWords left right).length ≤ max left.length right.length := by
  induction left generalizing right with
  | nil => simp [addWords]
  | cons first rest inductionHypothesis =>
      cases right with
      | nil => simp [addWords]
      | cons second tail =>
          have tailBound := inductionHypothesis tail
          simp only [addWords, List.length_cons]
          omega

theorem seedRemainderWords_length_lt (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) :
    (seedRemainderWords modulus seed nonempty).length <
      (trimWords modulus).length :=
  (divideWords_correct seed modulus nonempty).2

theorem squareModWords_length_lt (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) :
    (squareModWords modulus value nonempty).length <
      (trimWords modulus).length :=
  (divideWords_correct (schoolbookMultiply value value) modulus nonempty).2

theorem traceLoopWords_length_lt (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word)
    (termBound : term.length < (trimWords modulus).length)
    (accumulatorBound : accumulator.length < (trimWords modulus).length) :
    (traceLoopWords modulus nonempty steps term accumulator).1.length <
        (trimWords modulus).length ∧
      (traceLoopWords modulus nonempty steps term accumulator).2.length <
        (trimWords modulus).length := by
  induction steps generalizing term accumulator with
  | zero => exact ⟨termBound, accumulatorBound⟩
  | succ steps inductionHypothesis =>
      have nextTerm := squareModWords_length_lt modulus term nonempty
      have nextAccumulator :
          (trimWords (addWords accumulator term)).length <
            (trimWords modulus).length := by
        have trimmed := trimWords_length_le (addWords accumulator term)
        have added := addWords_length_le_max accumulator term
        omega
      simpa only [traceLoopWords] using
        inductionHypothesis
          (squareModWords modulus term nonempty)
          (trimWords (addWords accumulator term))
          nextTerm nextAccumulator

theorem traceModWords_length_lt (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWords modulus seed nonempty steps).length <
      (trimWords modulus).length := by
  have initialTerm := seedRemainderWords_length_lt modulus seed nonempty
  have positive : 0 < (trimWords modulus).length :=
    List.length_pos_iff_ne_nil.mpr nonempty
  have bounds := traceLoopWords_length_lt modulus nonempty steps
    (seedRemainderWords modulus seed nonempty) [] initialTerm (by simp; omega)
  exact bounds.2

end Cryptopals.GF128WordTraceLength63
