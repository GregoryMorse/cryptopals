import GF128WordSquareModDivisionWork63

set_option autoImplicit false

namespace Cryptopals.GF128WordTraceDivisionWork63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open GF128WordTrace GF128WordTraceLength63
open GF128WordDivisionCellWork63 GF128WordSquareModDivisionWork63

abbrev Word := GF128Bit.Word

def squareDivisionCells (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) : Nat :=
  loopCellVisits (trimWords (schoolbookMultiply value value)).length
    (trimWords modulus) nonempty (trimWords (schoolbookMultiply value value))
    (List.replicate (quotientSize (trimWords (schoolbookMultiply value value))
      (trimWords modulus)) 0)

theorem square_division_cells_le_modulus (modulus value : List Word)
    (nonempty : trimWords modulus ≠ [])
    (valueBound : value.length < (trimWords modulus).length) :
    squareDivisionCells modulus value nonempty ≤
      (2 * modulus.length) *
        (modulus.length * (2 * modulus.length) + 4 * modulus.length + 1) := by
  have original := square_mod_division_cells_le modulus value nonempty
  have trimBound := GF128WordTraceLength63.trimWords_length_le modulus
  have lengthBound : value.length ≤ modulus.length := by omega
  have twiceBound := Nat.mul_le_mul_left 2 lengthBound
  have productBound := Nat.mul_le_mul_left modulus.length twiceBound
  have innerBound :
      modulus.length * (2 * value.length) + 4 * value.length + 1 ≤
        modulus.length * (2 * modulus.length) +
          4 * modulus.length + 1 := by omega
  have firstScaled := Nat.mul_le_mul_right
    (modulus.length * (2 * value.length) + 4 * value.length + 1)
    twiceBound
  have secondScaled := Nat.mul_le_mul_left (2 * modulus.length) innerBound
  exact original.trans (firstScaled.trans secondScaled)

/-- The trace recurrence with a charged division-cell count. -/
def traceLoopWithDivisionCells (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) :
    Nat → List Word → List Word → (List Word × List Word) × Nat
  | 0, term, accumulator => ((term, accumulator), 0)
  | steps + 1, term, accumulator =>
      let later := traceLoopWithDivisionCells modulus nonempty steps
        (squareModWords modulus term nonempty)
        (trimWords (addWords accumulator term))
      (later.1, squareDivisionCells modulus term nonempty + later.2)

theorem trace_loop_with_division_cells_result (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word) :
    (traceLoopWithDivisionCells modulus nonempty steps term accumulator).1 =
      traceLoopWords modulus nonempty steps term accumulator := by
  induction steps generalizing term accumulator with
  | zero => rfl
  | succ steps ih =>
      simp only [traceLoopWithDivisionCells, traceLoopWords]
      exact ih _ _

theorem trace_loop_division_cells_le (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word)
    (termBound : term.length < (trimWords modulus).length) :
    (traceLoopWithDivisionCells modulus nonempty steps term accumulator).2 ≤
      steps * ((2 * modulus.length) *
        (modulus.length * (2 * modulus.length) +
          4 * modulus.length + 1)) := by
  induction steps generalizing term accumulator with
  | zero => simp [traceLoopWithDivisionCells]
  | succ steps ih =>
      have nextTerm := squareModWords_length_lt modulus term nonempty
      have tail := ih (squareModWords modulus term nonempty)
        (trimWords (addWords accumulator term)) nextTerm
      have one := square_division_cells_le_modulus modulus term nonempty termBound
      simp only [traceLoopWithDivisionCells]
      rw [Nat.succ_mul]
      omega

def traceModWithDivisionCells (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) : List Word × Nat :=
  let initial := seedRemainderWords modulus seed nonempty
  let traced := traceLoopWithDivisionCells modulus nonempty steps initial []
  let seedCells := loopCellVisits (trimWords seed).length (trimWords modulus)
    nonempty (trimWords seed)
    (List.replicate (quotientSize (trimWords seed) (trimWords modulus)) 0)
  (traced.1.2, seedCells + traced.2)

theorem trace_mod_with_division_cells_result (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWithDivisionCells modulus seed nonempty steps).1 =
      traceModWords modulus seed nonempty steps := by
  exact congrArg Prod.snd
    (trace_loop_with_division_cells_result modulus nonempty steps
      (seedRemainderWords modulus seed nonempty) [])

theorem trace_mod_division_cells_le (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWithDivisionCells modulus seed nonempty steps).2 ≤
      seed.length *
        (modulus.length * seed.length + 2 * seed.length + 1) +
      steps * ((2 * modulus.length) *
        (modulus.length * (2 * modulus.length) +
          4 * modulus.length + 1)) := by
  have seedBound := divide_words_cell_visits_input_le seed modulus nonempty
  have termBound := seedRemainderWords_length_lt modulus seed nonempty
  have traceBound := trace_loop_division_cells_le modulus nonempty steps
    (seedRemainderWords modulus seed nonempty) [] termBound
  simp only [traceModWithDivisionCells]
  omega

end Cryptopals.GF128WordTraceDivisionWork63
