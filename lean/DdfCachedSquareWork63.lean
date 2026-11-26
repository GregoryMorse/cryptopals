import DdfCachedLoop63
import GF128WordSquareModDivisionWork63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Coefficient-list division-cell work for one logical cached Frobenius
update in the source DDF controller. This charges the actual 128 repeated
modular squarings, not the bit cost of field operations. -/
namespace Cryptopals.DdfCachedSquareWork63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open GF128WordTraceLength63 GF128WordDivisionCellWork63
open GF128WordSquareModDivisionWork63
open DdfCachedState63 DdfCachedLoop63

abbrev Word := GF128Bit.Word

def CacheWidth (state : State) : Prop :=
  state.cached.length < state.algebra.current.length

theorem square_iter_length_le (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat)
    (bound : value.length ≤ modulus.length) :
    (squareModIter modulus nonempty steps value).length ≤ modulus.length := by
  cases steps with
  | zero => simpa only [squareModIter] using bound
  | succ steps =>
      have reduced := squareModWords_length_lt modulus
        (squareModIter modulus nonempty steps value) nonempty
      have trimmed := trimWords_length_le modulus
      simp only [squareModIter]
      omega

theorem advance_length_lt (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) :
    (DdfCachedArithmetic63.advance modulus nonempty value).length <
      modulus.length := by
  have reduced := squareModWords_length_lt modulus
    (squareModIter modulus nonempty 127 value) nonempty
  have trimmed := trimWords_length_le modulus
  unfold DdfCachedArithmetic63.advance DdfCachedArithmetic63.advanceN
  change (squareModWords modulus (squareModIter modulus nonempty 127 value)
    nonempty).length < modulus.length
  omega

theorem initial_cache_width (value : List Word)
    (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic)
    (squarefree : Squarefree (denote value))
    (canonical : trimWords value = value) :
    CacheWidth (initial value nonempty monic squarefree canonical) := by
  have remainder := (divideWords_correct [0, 1] value nonempty).2
  unfold CacheWidth
  change (DdfCachedArithmetic63.remainder value [0, 1] nonempty).length < value.length
  simpa only [DdfCachedArithmetic63.remainder, canonical] using remainder

theorem step_cache_width (state : State) : CacheWidth (step state) := by
  unfold CacheWidth
  change (nextCached state).length < (nextCurrent state).length
  unfold nextCached
  split_ifs with unit
  · have current : nextCurrent state = state.algebra.current := by
      simp only [nextCurrent, unit, ite_true]
    rw [current]
    exact advance_length_lt state.algebra.current state.cached
      state.algebra.currentNonempty
  · have remainder := (divideWords_correct
      (DdfCachedArithmetic63.advance state.algebra.current
        state.algebra.currentNonempty state.cached)
      (nextCurrent state) (nextCurrent_nonempty state)).2
    simpa only [DdfCachedArithmetic63.remainder, nextCurrent_canonical state] using remainder

theorem step_current_length_le (state : State) :
    (step state).algebra.current.length ≤ state.algebra.current.length := by
  have degree := step_degree_le state
  have left := current_length (step state)
  have right := current_length state
  omega

/-- Cells visited by the executable division inside one modular square. -/
def squareCells (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) : Nat :=
  loopCellVisits (trimWords (schoolbookMultiply value value)).length
    (trimWords modulus) nonempty (trimWords (schoolbookMultiply value value))
    (List.replicate (quotientSize (trimWords (schoolbookMultiply value value))
      (trimWords modulus)) 0)

def squareCellCap (width : Nat) : Nat :=
  (2 * width) * (width * (2 * width) + 4 * width + 1)

theorem square_cells_le_cap (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (width : Nat)
    (modulusBound : modulus.length ≤ width)
    (valueBound : value.length ≤ width) :
    squareCells modulus value nonempty ≤ squareCellCap width := by
  have source := square_mod_division_cells_le modulus value nonempty
  have twice := Nat.mul_le_mul_left 2 valueBound
  have first := Nat.mul_le_mul_left modulus.length twice
  have first' := Nat.mul_le_mul_right (2 * width) modulusBound
  have second := Nat.mul_le_mul_left 4 valueBound
  have inner : modulus.length * (2 * value.length) + 4 * value.length + 1 ≤
      width * (2 * width) + 4 * width + 1 := by omega
  have outer := Nat.mul_le_mul twice inner
  exact source.trans (by simpa only [squareCells, squareCellCap] using outer)

def squareIterCells (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) : Nat → List Word → Nat
  | 0, _ => 0
  | steps + 1, value =>
      squareIterCells modulus nonempty steps value +
        squareCells modulus (squareModIter modulus nonempty steps value) nonempty

theorem square_iter_cells_le (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (steps width : Nat)
    (modulusBound : modulus.length ≤ width)
    (valueBound : value.length ≤ modulus.length) :
    squareIterCells modulus nonempty steps value ≤ steps * squareCellCap width := by
  induction steps with
  | zero => simp [squareIterCells]
  | succ steps ih =>
      have intermediate := square_iter_length_le modulus value nonempty steps valueBound
      have head := square_cells_le_cap modulus
        (squareModIter modulus nonempty steps value) nonempty width
        modulusBound (intermediate.trans modulusBound)
      simp only [squareIterCells, Nat.succ_mul]
      omega

theorem cached_advance_cells_le (state : State) (cache : CacheWidth state)
    (width : Nat) (modulusBound : state.algebra.current.length ≤ width) :
    squareIterCells state.algebra.current state.algebra.currentNonempty 128
      state.cached ≤ 128 * squareCellCap width := by
  apply square_iter_cells_le
  · exact modulusBound
  · exact Nat.le_of_lt cache

/-- One canonical 128-square advance is charged for each active DDF round.
    Additional source reevaluations are deliberately outside this charge. -/
def loopSquareCells (state : State) : Nat := by
  if active : Running state then
    exact squareIterCells state.algebra.current state.algebra.currentNonempty
      128 state.cached + loopSquareCells (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_square_cells_le (state : State) (cache : CacheWidth state)
    (width : Nat) (currentBound : state.algebra.current.length ≤ width) :
    loopSquareCells state ≤ (loop state).rounds * (128 * squareCellCap width) := by
  rw [loopSquareCells, loop]
  split
  · rename_i active
    have nextWidth := step_cache_width state
    have nextBound := (step_current_length_le state).trans currentBound
    have later := loop_square_cells_le (step state) nextWidth width nextBound
    have current := cached_advance_cells_le state cache width currentBound
    change squareIterCells state.algebra.current state.algebra.currentNonempty
      128 state.cached + loopSquareCells (step state) ≤
        ((loop (step state)).rounds + 1) * (128 * squareCellCap width)
    rw [Nat.add_mul]
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem initial_loop_square_cells_le (value : List Word)
    (nonempty : trimWords value ≠ [])
    (monic : (denote value).Monic)
    (squarefree : Squarefree (denote value))
    (canonical : trimWords value = value) :
    loopSquareCells (initial value nonempty monic squarefree canonical) ≤
      (value.length - 1) * (128 * squareCellCap value.length) := by
  let state := initial value nonempty monic squarefree canonical
  have work := loop_square_cells_le state
    (initial_cache_width value nonempty monic squarefree canonical)
    value.length (by rfl)
  have rounds := loop_rounds_bound state
  have scaled := Nat.mul_le_mul_right (128 * squareCellCap value.length) rounds
  have measureEq : DdfCachedLoop63.measure state = value.length - 1 := by
    simp only [DdfCachedLoop63.measure, state, initial,
      GF128WordFrobenius.ddfInitial]
  rw [measureEq] at scaled
  exact work.trans scaled

end Cryptopals.DdfCachedSquareWork63
