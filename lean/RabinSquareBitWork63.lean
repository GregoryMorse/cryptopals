import RabinSource63
import GF128WordSchoolbookBitWork63
import GF128WordDivisionBitWork63
import GF128WordSquareModDivisionWork63

set_option autoImplicit false

/-! Source-shaped bit charges for the schoolbook square and manual division
performed by each cached Rabin modular squaring. -/
namespace Cryptopals.RabinSquareBitWork63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open GF128WordTraceLength63 GF128WordSchoolbookBitWork63
open GF128WordDivisionBitWork63 GF128WordSquareModDivisionWork63

abbrev Word := GF128Bit.Word

structure SquareBitWork where
  result : List Word
  bitCharge : Nat

def squareWithBitWork (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) : SquareBitWork :=
  let school := schoolbookWithBitWork value value
  let division := divideWordsWithBitWork school.result modulus nonempty
  ⟨division.remainder, school.bitCharge + division.bitCharge⟩

theorem square_bit_result (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) :
    (squareWithBitWork modulus value nonempty).result =
      squareModWords modulus value nonempty := by
  change (divideWordsWithBitWork
    (schoolbookWithBitWork value value).result modulus nonempty).remainder =
      (divideWords (schoolbookMultiply value value) modulus nonempty).2
  rw [schoolbook_bit_result]
  exact congrArg Prod.snd
    (divide_words_bit_result (schoolbookMultiply value value) modulus nonempty)

def squareBitCap (width : Nat) : Nat :=
  width * width * (770 * 128) +
    (2 * width) * ((width + 514) * GF128WordDivisionBitWork63.BitCap)

theorem square_bit_charge_le (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (width : Nat)
    (modulusBound : modulus.length ≤ width)
    (valueBound : value.length ≤ width) :
    (squareWithBitWork modulus value nonempty).bitCharge ≤
      squareBitCap width := by
  have school := schoolbook_bit_charge_le_lengths value value
  have widthSquare := Nat.mul_le_mul valueBound valueBound
  have schoolBound : (schoolbookWithBitWork value value).bitCharge ≤
      width * width * (770 * 128) :=
    school.trans (Nat.mul_le_mul_right _ widthSquare)
  have division := divide_words_bit_charge_le
    (schoolbookMultiply value value) modulus nonempty
  have length := schoolbook_length_le value value
  have dividendBound : (schoolbookMultiply value value).length ≤
      2 * width := by omega
  have divisorBound :
      (modulus.length + 514) * GF128WordDivisionBitWork63.BitCap ≤
        (width + 514) * GF128WordDivisionBitWork63.BitCap :=
    Nat.mul_le_mul_right _ (by omega)
  have divisionBound :
      (divideWordsWithBitWork (schoolbookMultiply value value)
        modulus nonempty).bitCharge ≤
          (2 * width) *
            ((width + 514) * GF128WordDivisionBitWork63.BitCap) :=
    division.trans (Nat.mul_le_mul dividendBound divisorBound)
  change (schoolbookWithBitWork value value).bitCharge +
    (divideWordsWithBitWork (schoolbookWithBitWork value value).result
      modulus nonempty).bitCharge ≤ squareBitCap width
  rw [schoolbook_bit_result]
  unfold squareBitCap
  omega

def squareIterWithBitWork (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) :
    Nat → List Word → List Word × Nat
  | 0, value => (value, 0)
  | steps + 1, value =>
      let previous := squareIterWithBitWork modulus nonempty steps value
      let square := squareWithBitWork modulus previous.1 nonempty
      (square.result, previous.2 + square.bitCharge)

theorem square_iter_bit_result (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (squareIterWithBitWork modulus nonempty steps value).1 =
      squareModIter modulus nonempty steps value := by
  induction steps with
  | zero => rfl
  | succ steps ih =>
      simp only [squareIterWithBitWork, squareModIter,
        square_bit_result, ih]

theorem square_iter_result_length_le (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (valueBound : value.length ≤ modulus.length) :
    (squareIterWithBitWork modulus nonempty steps value).1.length ≤
      modulus.length := by
  cases steps with
  | zero => simpa only [squareIterWithBitWork] using valueBound
  | succ steps =>
      rw [square_iter_bit_result]
      have reduced := squareModWords_length_lt modulus
        (squareModIter modulus nonempty steps value) nonempty
      have trimmed := trimWords_length_le modulus
      simpa only [squareModIter] using
        (show (squareModWords modulus
          (squareModIter modulus nonempty steps value) nonempty).length ≤
            modulus.length by omega)

theorem square_iter_bit_charge_le (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (steps width : Nat)
    (modulusBound : modulus.length ≤ width)
    (valueBound : value.length ≤ modulus.length) :
    (squareIterWithBitWork modulus nonempty steps value).2 ≤
      steps * squareBitCap width := by
  induction steps with
  | zero => simp [squareIterWithBitWork]
  | succ steps ih =>
      have intermediate := square_iter_result_length_le
        modulus value nonempty steps valueBound
      have head := square_bit_charge_le modulus
        (squareIterWithBitWork modulus nonempty steps value).1
        nonempty width modulusBound (intermediate.trans modulusBound)
      have decomp : (steps + 1) * squareBitCap width =
          steps * squareBitCap width + squareBitCap width := by ring
      rw [squareIterWithBitWork, decomp]
      omega

def CacheWidth {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) : Prop :=
  state.cached.length ≤ modulus.length

theorem initial_cache_width (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) :
    CacheWidth (RabinCached63.initial modulus nonempty) := by
  have remainder := (divideWords_correct [0, 1] modulus nonempty).2
  have trimmed := trimWords_length_le modulus
  unfold CacheWidth
  change ((divideWords [0, 1] modulus nonempty).2).length ≤ modulus.length
  omega

theorem step_cache_width {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) :
    CacheWidth (RabinCached63.step state) := by
  have reduced := squareModWords_length_lt modulus
    (squareModIter modulus nonempty 127 state.cached) nonempty
  have trimmed := trimWords_length_le modulus
  unfold CacheWidth
  change (DdfCachedArithmetic63.advanceN modulus nonempty 128 state.cached).length ≤
    modulus.length
  rw [DdfCachedArithmetic63.advanceN]
  change (squareModWords modulus
    (squareModIter modulus nonempty 127 state.cached) nonempty).length ≤
      modulus.length
  omega

def stepBitCharge {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) : Nat :=
  (squareIterWithBitWork modulus nonempty 128 state.cached).2

theorem step_bit_charge_le {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty)
    (cache : CacheWidth state) (width : Nat)
    (modulusBound : modulus.length ≤ width) :
    stepBitCharge state ≤ 128 * squareBitCap width := by
  exact square_iter_bit_charge_le modulus state.cached nonempty
    128 width modulusBound cache

theorem step_bit_result {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) :
    (squareIterWithBitWork modulus nonempty 128 state.cached).1 =
      (RabinCached63.step state).cached := by
  rw [square_iter_bit_result]
  change squareModIter modulus nonempty 128 state.cached =
    DdfCachedArithmetic63.advanceN modulus nonempty 128 state.cached
  rw [DdfCachedArithmetic63.advanceN]

def bitChargeRun {modulus : List Word} {nonempty : trimWords modulus ≠ []} :
    Nat → RabinCached63.State modulus nonempty → List Nat → Nat
  | 0, _, _ => 0
  | rounds + 1, state, targets =>
      let next := RabinCached63.step state
      let current := stepBitCharge state
      if next.index ∈ targets ∧ RabinCached63.witness next ≠ [1] then current
      else current + bitChargeRun rounds next targets

theorem bit_charge_run_le_input_rounds {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (rounds : Nat) (state : RabinCached63.State modulus nonempty)
    (targets : List Nat) (cache : CacheWidth state) :
    bitChargeRun rounds state targets ≤
      rounds * (128 * squareBitCap modulus.length) := by
  induction rounds generalizing state with
  | zero => simp [bitChargeRun]
  | succ rounds ih =>
      have head := step_bit_charge_le state cache
        modulus.length (Nat.le_refl _)
      have tail := ih (RabinCached63.step state)
        (step_cache_width state)
      have decomp : (rounds + 1) * (128 * squareBitCap modulus.length) =
          rounds * (128 * squareBitCap modulus.length) +
            128 * squareBitCap modulus.length := by ring
      rw [bitChargeRun]
      split
      · rw [decomp]
        omega
      · rw [decomp]
        omega

end Cryptopals.RabinSquareBitWork63
