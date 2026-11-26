import GF128WordTraceLength63

set_option autoImplicit false

namespace Cryptopals.GF128WordTraceAccumulatorWork63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius GF128WordTrace
open GF128WordTraceLength63

abbrev Word := GF128Bit.Word

/-- Each overlapping coefficient pair in `addWords` performs one 128-bit XOR. -/
def addWordsWithCount : List Word → List Word → List Word × Nat
  | [], right => (right, 0)
  | left, [] => (left, 0)
  | first :: rest, second :: tail =>
      let later := addWordsWithCount rest tail
      ((first ^^^ second) :: later.1, later.2 + 1)

theorem add_words_count_result (left right : List Word) :
    (addWordsWithCount left right).1 = addWords left right := by
  induction left generalizing right with
  | nil => rfl
  | cons first rest ih =>
      cases right with
      | nil => rfl
      | cons second tail =>
          simp only [addWordsWithCount, addWords, ih]

theorem add_words_count_le_left (left right : List Word) :
    (addWordsWithCount left right).2 ≤ left.length := by
  induction left generalizing right with
  | nil => simp [addWordsWithCount]
  | cons first rest ih =>
      cases right with
      | nil => simp [addWordsWithCount]
      | cons second tail =>
          have later := ih tail
          simp only [addWordsWithCount, List.length_cons]
          omega

theorem add_words_count_le_right (left right : List Word) :
    (addWordsWithCount left right).2 ≤ right.length := by
  induction left generalizing right with
  | nil => simp [addWordsWithCount]
  | cons first rest ih =>
      cases right with
      | nil => simp [addWordsWithCount]
      | cons second tail =>
          have later := ih tail
          simp only [addWordsWithCount, List.length_cons]
          omega

structure TraceAccumulatorWork where
  term : List Word
  accumulator : List Word
  cells : Nat
  xorBitPositions : Nat

/-- Charge one visited list cell per overlapping addition and one per final
    trim input cell; coefficient XORs charge 128 bit positions each. -/
def traceLoopWithAccumulatorWork (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) :
    Nat → List Word → List Word → TraceAccumulatorWork
  | 0, term, accumulator => ⟨term, accumulator, 0, 0⟩
  | steps + 1, term, accumulator =>
      let addition := addWordsWithCount accumulator term
      let later := traceLoopWithAccumulatorWork modulus nonempty steps
        (squareModWords modulus term nonempty) (trimWords addition.1)
      ⟨later.term, later.accumulator,
        addition.2 + addition.1.length + later.cells,
        128 * addition.2 + later.xorBitPositions⟩

theorem trace_loop_accumulator_result (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word) :
    let work := traceLoopWithAccumulatorWork modulus nonempty steps
      term accumulator
    (work.term, work.accumulator) =
      traceLoopWords modulus nonempty steps term accumulator := by
  induction steps generalizing term accumulator with
  | zero => rfl
  | succ steps ih =>
      simp only [traceLoopWithAccumulatorWork, traceLoopWords,
        add_words_count_result]
      exact ih _ _

theorem trace_loop_accumulator_bounds (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word)
    (termBound : term.length < (trimWords modulus).length)
    (accumulatorBound : accumulator.length < (trimWords modulus).length) :
    let work := traceLoopWithAccumulatorWork modulus nonempty steps
      term accumulator
    work.cells ≤ steps * (2 * modulus.length) ∧
      work.xorBitPositions ≤ steps * (128 * modulus.length) := by
  induction steps generalizing term accumulator with
  | zero => simp [traceLoopWithAccumulatorWork]
  | succ steps ih =>
      have nextTerm := squareModWords_length_lt modulus term nonempty
      have added := addWords_length_le_max accumulator term
      have trimmed := trimWords_length_le (addWordsWithCount accumulator term).1
      have additionResult := add_words_count_result accumulator term
      have nextAccumulator :
          (trimWords (addWordsWithCount accumulator term).1).length <
            (trimWords modulus).length := by
        rw [additionResult] at trimmed ⊢
        omega
      have tail := ih (squareModWords modulus term nonempty)
        (trimWords (addWordsWithCount accumulator term).1)
        nextTerm nextAccumulator
      have overlap := add_words_count_le_left accumulator term
      have visitBound :
          (addWordsWithCount accumulator term).2 +
            (addWordsWithCount accumulator term).1.length ≤
              2 * modulus.length := by
        rw [additionResult]
        have modulusLength := trimWords_length_le modulus
        omega
      have xorBound : 128 * (addWordsWithCount accumulator term).2 ≤
          128 * modulus.length := by
        have modulusLength := trimWords_length_le modulus
        omega
      simp only [traceLoopWithAccumulatorWork]
      constructor
      · rw [Nat.succ_mul steps (2 * modulus.length)]
        omega
      · rw [Nat.succ_mul steps (128 * modulus.length)]
        omega

def traceModWithAccumulatorWork (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    TraceAccumulatorWork :=
  traceLoopWithAccumulatorWork modulus nonempty steps
    (seedRemainderWords modulus seed nonempty) []

theorem trace_mod_accumulator_result (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWithAccumulatorWork modulus seed nonempty steps).accumulator =
      traceModWords modulus seed nonempty steps := by
  have result := trace_loop_accumulator_result modulus nonempty steps
    (seedRemainderWords modulus seed nonempty) []
  exact congrArg Prod.snd result

theorem trace_mod_accumulator_bounds (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWithAccumulatorWork modulus seed nonempty steps).cells ≤
        steps * (2 * modulus.length) ∧
      (traceModWithAccumulatorWork modulus seed nonempty steps).xorBitPositions ≤
        steps * (128 * modulus.length) := by
  have seedBound := seedRemainderWords_length_lt modulus seed nonempty
  have emptyBound : ([] : List Word).length < (trimWords modulus).length := by
    have positive := List.length_pos_iff_ne_nil.mpr nonempty
    simpa using positive
  exact trace_loop_accumulator_bounds modulus nonempty steps
    (seedRemainderWords modulus seed nonempty) [] seedBound emptyBound

end Cryptopals.GF128WordTraceAccumulatorWork63
