import GF128WordSchoolbookBitWork63
import GF128WordTraceSchoolbookWork63

set_option autoImplicit false

namespace Cryptopals.GF128WordTraceSchoolbookBitWork63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius GF128WordTrace
open GF128WordSchoolbookWork63 GF128WordSchoolbookBitWork63
open GF128WordTraceSchoolbookWork63

abbrev Word := GF128Bit.Word

/-- The instrumented square is exactly the dividend of the executable
    square-and-reduce step. This theorem leaves division work uncharged. -/
theorem square_dividend_bit_result (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) :
    (divideWords (schoolbookWithBitWork value value).result
      modulus nonempty).2 = squareModWords modulus value nonempty := by
  rw [schoolbook_bit_result]
  rfl

structure TraceSchoolbookBitWork where
  term : List Word
  accumulator : List Word
  bitCharge : Nat

/-- Charge the schoolbook multiplication in each executable trace square. -/
def traceLoopWithSchoolbookBitWork (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) :
    Nat → List Word → List Word → TraceSchoolbookBitWork
  | 0, term, accumulator => ⟨term, accumulator, 0⟩
  | steps + 1, term, accumulator =>
      let square := schoolbookWithBitWork term term
      let later := traceLoopWithSchoolbookBitWork modulus nonempty steps
        (squareModWords modulus term nonempty)
        (trimWords (addWords accumulator term))
      ⟨later.term, later.accumulator, square.bitCharge + later.bitCharge⟩

theorem trace_loop_bit_result (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word) :
    let work := traceLoopWithSchoolbookBitWork modulus nonempty steps
      term accumulator
    (work.term, work.accumulator) =
      traceLoopWords modulus nonempty steps term accumulator := by
  induction steps generalizing term accumulator with
  | zero => rfl
  | succ steps ih =>
      simpa only [traceLoopWithSchoolbookBitWork, traceLoopWords]
        using ih (squareModWords modulus term nonempty)
          (trimWords (addWords accumulator term))

theorem trace_loop_bit_charge_le_counts (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (term accumulator : List Word) :
    (traceLoopWithSchoolbookBitWork modulus nonempty steps
      term accumulator).bitCharge ≤
        (traceLoopWithSchoolbookWork modulus nonempty steps
          term accumulator).fieldMultiplications * (770 * 128) := by
  induction steps generalizing term accumulator with
  | zero => simp [traceLoopWithSchoolbookBitWork,
      traceLoopWithSchoolbookWork]
  | succ steps ih =>
      have head := schoolbook_bit_charge_le_counts term term
      have tail := ih (squareModWords modulus term nonempty)
        (trimWords (addWords accumulator term))
      simp only [traceLoopWithSchoolbookBitWork,
        traceLoopWithSchoolbookWork]
      omega

def traceModWithSchoolbookBitWork (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    TraceSchoolbookBitWork :=
  traceLoopWithSchoolbookBitWork modulus nonempty steps
    (seedRemainderWords modulus seed nonempty) []

theorem trace_mod_bit_result (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWithSchoolbookBitWork modulus seed nonempty steps).accumulator =
      traceModWords modulus seed nonempty steps := by
  have result := trace_loop_bit_result modulus nonempty steps
    (seedRemainderWords modulus seed nonempty) []
  exact congrArg Prod.snd result

theorem trace_mod_bit_charge_le_counts (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWithSchoolbookBitWork modulus seed nonempty steps).bitCharge ≤
      (traceModWithSchoolbookWork modulus seed nonempty steps).fieldMultiplications *
        (770 * 128) := by
  exact trace_loop_bit_charge_le_counts modulus nonempty steps
    (seedRemainderWords modulus seed nonempty) []

theorem trace_mod_bit_charge_le_modulus (modulus seed : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (traceModWithSchoolbookBitWork modulus seed nonempty steps).bitCharge ≤
      steps * (modulus.length * modulus.length) * (770 * 128) := by
  have calls := (trace_mod_schoolbook_bounds modulus seed nonempty steps).2.1
  exact (trace_mod_bit_charge_le_counts modulus seed nonempty steps).trans
    (Nat.mul_le_mul_right (770 * 128) calls)

end Cryptopals.GF128WordTraceSchoolbookBitWork63
