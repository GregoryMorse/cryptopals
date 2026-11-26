import RabinSource63
import DdfCachedSquareWork63
import GF128WordSquareSchoolbookWork63

set_option autoImplicit false

/-! Source-shaped list-cell work for the 128 modular squarings in one cached
Rabin round. The two charges are the schoolbook square and its manual
remainder division; field-level bit costs are separate. -/
namespace Cryptopals.RabinSquareCellWork63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open GF128WordTraceLength63
open GF128WordSchoolbookWork63 GF128WordSquareSchoolbookWork63
open DdfCachedSquareWork63 RabinCached63

abbrev Word := GF128Bit.Word

def schoolbookIterCells (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) : Nat → List Word → Nat
  | 0, _ => 0
  | steps + 1, value =>
      schoolbookIterCells modulus nonempty steps value +
        (schoolbookWithWork
          (squareModIter modulus nonempty steps value)
          (squareModIter modulus nonempty steps value)).cells

theorem schoolbook_iter_cells_le (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (steps width : Nat)
    (modulusBound : modulus.length ≤ width)
    (valueBound : value.length ≤ modulus.length) :
    schoolbookIterCells modulus nonempty steps value ≤
      steps * GF128WordSquareSchoolbookWork63.squareCellCap width := by
  induction steps with
  | zero => simp [schoolbookIterCells]
  | succ steps ih =>
      have intermediate := DdfCachedSquareWork63.square_iter_length_le
        modulus value nonempty steps valueBound
      have school := GF128WordSquareSchoolbookWork63.square_work_cells_le_length
        (squareModIter modulus nonempty steps value)
      have cap := GF128WordSquareSchoolbookWork63.square_cell_cap_mono _ _
        (intermediate.trans modulusBound)
      simp only [schoolbookIterCells, Nat.succ_mul]
      omega

def coveredSquareIterCells (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) (value : List Word) : Nat :=
  DdfCachedSquareWork63.squareIterCells modulus nonempty steps value +
    schoolbookIterCells modulus nonempty steps value

def coveredSquareCellCap (width : Nat) : Nat :=
  DdfCachedSquareWork63.squareCellCap width +
    GF128WordSquareSchoolbookWork63.squareCellCap width

theorem covered_square_iter_cells_le (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (steps width : Nat)
    (modulusBound : modulus.length ≤ width)
    (valueBound : value.length ≤ modulus.length) :
    coveredSquareIterCells modulus nonempty steps value ≤
      steps * coveredSquareCellCap width := by
  have division := DdfCachedSquareWork63.square_iter_cells_le
    modulus value nonempty steps width modulusBound valueBound
  have school := schoolbook_iter_cells_le modulus value nonempty
    steps width modulusBound valueBound
  unfold coveredSquareIterCells coveredSquareCellCap
  calc
    _ ≤ steps * DdfCachedSquareWork63.squareCellCap width +
        steps * GF128WordSquareSchoolbookWork63.squareCellCap width :=
      Nat.add_le_add division school
    _ = steps * (DdfCachedSquareWork63.squareCellCap width +
        GF128WordSquareSchoolbookWork63.squareCellCap width) := by ring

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
  have reduced := DdfCachedSquareWork63.advance_length_lt
    modulus state.cached nonempty
  unfold CacheWidth
  change (DdfCachedArithmetic63.advance modulus nonempty state.cached).length ≤
    modulus.length
  omega

def stepCoveredCells {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) : Nat :=
  coveredSquareIterCells modulus nonempty 128 state.cached

theorem step_covered_cells_le {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty)
    (cache : CacheWidth state) (width : Nat)
    (modulusBound : modulus.length ≤ width) :
    stepCoveredCells state ≤ 128 * coveredSquareCellCap width := by
  exact covered_square_iter_cells_le modulus state.cached nonempty
    128 width modulusBound cache

theorem step_cached_eq_square_iter {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) :
    (RabinCached63.step state).cached =
      squareModIter modulus nonempty 128 state.cached := by
  change DdfCachedArithmetic63.advanceN modulus nonempty 128 state.cached = _
  rw [DdfCachedArithmetic63.advanceN]

def squareCellsRun {modulus : List Word} {nonempty : trimWords modulus ≠ []} :
    Nat → RabinCached63.State modulus nonempty → List Nat → Nat
  | 0, _, _ => 0
  | rounds + 1, state, targets =>
      let next := RabinCached63.step state
      let current := stepCoveredCells state
      if next.index ∈ targets ∧ RabinCached63.witness next ≠ [1] then current
      else current + squareCellsRun rounds next targets

theorem square_cells_run_le_input_rounds {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (rounds : Nat) (state : RabinCached63.State modulus nonempty)
    (targets : List Nat) (cache : CacheWidth state) :
    squareCellsRun rounds state targets ≤
      rounds * (128 * coveredSquareCellCap modulus.length) := by
  induction rounds generalizing state with
  | zero => simp [squareCellsRun]
  | succ rounds ih =>
      have head := step_covered_cells_le state cache
        modulus.length (Nat.le_refl _)
      have tail := ih (RabinCached63.step state)
        (step_cache_width state)
      have decomp : (rounds + 1) *
          (128 * coveredSquareCellCap modulus.length) =
          rounds * (128 * coveredSquareCellCap modulus.length) +
            128 * coveredSquareCellCap modulus.length := by ring
      rw [squareCellsRun]
      split
      · rw [decomp]
        omega
      · rw [decomp]
        omega

end Cryptopals.RabinSquareCellWork63
