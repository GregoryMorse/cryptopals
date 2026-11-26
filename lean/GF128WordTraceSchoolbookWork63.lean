import GF128WordSquareSchoolbookWork63

set_option autoImplicit false

namespace Cryptopals.GF128WordTraceSchoolbookWork63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius GF128WordTrace
open GF128WordTraceLength63 GF128WordSchoolbookWork63
open GF128WordSquareSchoolbookWork63

abbrev Word := GF128Bit.Word

structure TraceSchoolbookWork where
  term : List Word
  accumulator : List Word
  cells : Nat
  fieldMultiplications : Nat
  coefficientXors : Nat

/-- The executable trace recurrence with one source-shaped schoolbook square
    charged at each step. Seed reduction is charged separately. -/
def traceLoopWithSchoolbookWork (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) :
    Nat → List Word → List Word → TraceSchoolbookWork
  | 0, term, accumulator => ⟨term, accumulator, 0, 0, 0⟩
  | steps + 1, term, accumulator =>
      let square := schoolbookWithWork term term
      let later := traceLoopWithSchoolbookWork modulus nonempty steps
        (squareModWords modulus term nonempty)
        (trimWords (addWords accumulator term))
      ⟨later.term, later.accumulator,
        square.cells + later.cells,
        square.fieldMultiplications + later.fieldMultiplications,
        square.coefficientXors + later.coefficientXors⟩

theorem trace_loop_schoolbook_result (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word) :
    let work := traceLoopWithSchoolbookWork modulus nonempty steps
      term accumulator
    (work.term, work.accumulator) =
      traceLoopWords modulus nonempty steps term accumulator := by
  induction steps generalizing term accumulator with
  | zero => rfl
  | succ steps ih =>
      simpa only [traceLoopWithSchoolbookWork, traceLoopWords]
        using ih (squareModWords modulus term nonempty)
          (trimWords (addWords accumulator term))

theorem trace_loop_schoolbook_bounds (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word)
    (termBound : term.length < (trimWords modulus).length) :
    let work := traceLoopWithSchoolbookWork modulus nonempty steps
      term accumulator
    work.cells ≤ steps * squareCellCap modulus.length ∧
      work.fieldMultiplications ≤
        steps * (modulus.length * modulus.length) ∧
      work.coefficientXors ≤
        steps * (modulus.length * modulus.length) := by
  induction steps generalizing term accumulator with
  | zero => simp [traceLoopWithSchoolbookWork]
  | succ steps ih =>
      have nextTerm := squareModWords_length_lt modulus term nonempty
      have tail := ih (squareModWords modulus term nonempty)
        (trimWords (addWords accumulator term)) nextTerm
      have headCells := square_work_cells_le_modulus modulus term termBound
      have headMul := square_work_field_mul_le_modulus modulus term termBound
      have headXor := square_work_xor_le_modulus modulus term termBound
      simp only [traceLoopWithSchoolbookWork]
      repeat rw [Nat.succ_mul]
      constructor
      · omega
      constructor
      · omega
      · omega

def traceModWithSchoolbookWork (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    TraceSchoolbookWork :=
  traceLoopWithSchoolbookWork modulus nonempty steps
    (seedRemainderWords modulus seed nonempty) []

theorem trace_mod_schoolbook_result (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWithSchoolbookWork modulus seed nonempty steps).accumulator =
      traceModWords modulus seed nonempty steps := by
  have result := trace_loop_schoolbook_result modulus nonempty steps
    (seedRemainderWords modulus seed nonempty) []
  exact congrArg Prod.snd result

theorem trace_mod_schoolbook_bounds (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWithSchoolbookWork modulus seed nonempty steps).cells ≤
        steps * squareCellCap modulus.length ∧
      (traceModWithSchoolbookWork modulus seed nonempty steps).fieldMultiplications ≤
        steps * (modulus.length * modulus.length) ∧
      (traceModWithSchoolbookWork modulus seed nonempty steps).coefficientXors ≤
        steps * (modulus.length * modulus.length) := by
  exact trace_loop_schoolbook_bounds modulus nonempty steps
    (seedRemainderWords modulus seed nonempty) []
    (seedRemainderWords_length_lt modulus seed nonempty)

end Cryptopals.GF128WordTraceSchoolbookWork63
