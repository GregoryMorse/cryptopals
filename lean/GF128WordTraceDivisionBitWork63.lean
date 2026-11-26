import GF128WordDivisionBitWork63
import GF128WordSquareModDivisionWork63
import GF128WordTraceDivisionWork63

set_option autoImplicit false

namespace Cryptopals.GF128WordTraceDivisionBitWork63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius GF128WordTrace
open GF128WordTraceLength63 GF128WordSquareModDivisionWork63
open GF128WordDivisionBitWork63

abbrev Word := GF128Bit.Word

/-- The remainder from the charged square division is the executable square. -/
theorem square_division_bit_result (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) :
    (divideWordsWithBitWork (schoolbookMultiply value value)
      modulus nonempty).remainder = squareModWords modulus value nonempty := by
  have result := divide_words_bit_result
    (schoolbookMultiply value value) modulus nonempty
  exact congrArg Prod.snd result

theorem square_division_bit_charge_le (modulus value : List Word)
    (nonempty : trimWords modulus ≠ [])
    (valueBound : value.length < (trimWords modulus).length) :
    (divideWordsWithBitWork (schoolbookMultiply value value)
      modulus nonempty).bitCharge ≤
        (2 * modulus.length) * ((modulus.length + 514) * BitCap) := by
  have work := divide_words_bit_charge_le
    (schoolbookMultiply value value) modulus nonempty
  have squareLength := schoolbook_length_le value value
  have trimBound := trimWords_length_le modulus
  have inputBound : (schoolbookMultiply value value).length ≤
      2 * modulus.length := by omega
  exact work.trans (Nat.mul_le_mul_right
    ((modulus.length + 514) * BitCap) inputBound)

/-- Charge every square-and-reduce division in the executable trace loop. -/
def traceLoopWithDivisionBitWork (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) :
    Nat → List Word → List Word → (List Word × List Word) × Nat
  | 0, term, accumulator => ((term, accumulator), 0)
  | steps + 1, term, accumulator =>
      let square := divideWordsWithBitWork
        (schoolbookMultiply term term) modulus nonempty
      let later := traceLoopWithDivisionBitWork modulus nonempty steps
        (squareModWords modulus term nonempty)
        (trimWords (addWords accumulator term))
      (later.1, square.bitCharge + later.2)

theorem trace_loop_division_bit_result (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word) :
    (traceLoopWithDivisionBitWork modulus nonempty steps term accumulator).1 =
      traceLoopWords modulus nonempty steps term accumulator := by
  induction steps generalizing term accumulator with
  | zero => rfl
  | succ steps ih =>
      simp only [traceLoopWithDivisionBitWork, traceLoopWords]
      exact ih _ _

theorem trace_loop_division_bit_charge_le (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word)
    (termBound : term.length < (trimWords modulus).length) :
    (traceLoopWithDivisionBitWork modulus nonempty steps term accumulator).2 ≤
      steps * ((2 * modulus.length) *
        ((modulus.length + 514) * BitCap)) := by
  induction steps generalizing term accumulator with
  | zero => simp [traceLoopWithDivisionBitWork]
  | succ steps ih =>
      have nextBound := squareModWords_length_lt modulus term nonempty
      have tail := ih (squareModWords modulus term nonempty)
        (trimWords (addWords accumulator term)) nextBound
      have head := square_division_bit_charge_le modulus term nonempty termBound
      simp only [traceLoopWithDivisionBitWork]
      rw [Nat.succ_mul]
      omega

/-- Includes seed reduction and every subsequent square division. -/
def traceModWithDivisionBitWork (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) : List Word × Nat :=
  let initial := divideWordsWithBitWork seed modulus nonempty
  let traced := traceLoopWithDivisionBitWork modulus nonempty steps
    initial.remainder []
  (traced.1.2, initial.bitCharge + traced.2)

theorem trace_mod_division_bit_result (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWithDivisionBitWork modulus seed nonempty steps).1 =
      traceModWords modulus seed nonempty steps := by
  have initial := divide_words_bit_result seed modulus nonempty
  have initialRemainder :
      (divideWordsWithBitWork seed modulus nonempty).remainder =
        seedRemainderWords modulus seed nonempty := congrArg Prod.snd initial
  simp only [traceModWithDivisionBitWork, traceModWords]
  rw [initialRemainder, trace_loop_division_bit_result]

theorem trace_mod_division_bit_charge_le (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWithDivisionBitWork modulus seed nonempty steps).2 ≤
      seed.length * ((modulus.length + 514) * BitCap) +
        steps * ((2 * modulus.length) *
          ((modulus.length + 514) * BitCap)) := by
  have initial := divide_words_bit_charge_le seed modulus nonempty
  have initialRemainder :
      (divideWordsWithBitWork seed modulus nonempty).remainder =
        seedRemainderWords modulus seed nonempty :=
    congrArg Prod.snd (divide_words_bit_result seed modulus nonempty)
  have termBound := seedRemainderWords_length_lt modulus seed nonempty
  have tail := trace_loop_division_bit_charge_le modulus nonempty steps
    (divideWordsWithBitWork seed modulus nonempty).remainder []
    (by rw [initialRemainder]; exact termBound)
  simp only [traceModWithDivisionBitWork]
  omega

end Cryptopals.GF128WordTraceDivisionBitWork63
