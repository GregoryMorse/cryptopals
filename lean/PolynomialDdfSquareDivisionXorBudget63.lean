import PolynomialDdfAddXorBudget63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Source-shaped upper count of coefficient XOR calls in the manual long
division following every cached DDF schoolbook square. The existing counted
division result supplies the exact number of cancellation iterations; each
iteration calls `xorAt` once per divisor coefficient and once for quotient. -/
namespace Cryptopals.PolynomialDdfSquareDivisionXorBudget63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open GF128WordDivisionSteps63 GF128WordSquareModDivisionWork63
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 PolynomialDdfSchoolbookBudget63
open PolynomialDdfAddXorBudget63

abbrev Word := GF128Bit.Word

def divisionXorCalls (dividend divisor : List Word)
    (nonempty : trimWords divisor ≠ []) : Nat :=
  (divideWordsWithSteps dividend divisor nonempty).2 *
    ((trimWords divisor).length + 1)

theorem division_xor_calls_le (dividend divisor : List Word)
    (nonempty : trimWords divisor ≠ []) :
    divisionXorCalls dividend divisor nonempty ≤
      dividend.length * (divisor.length + 1) := by
  have steps := divide_words_with_steps_le dividend divisor nonempty
  have divisorBound := GF128WordTraceLength63.trimWords_length_le divisor
  have plus := Nat.add_le_add_right divisorBound 1
  have scaled := Nat.mul_le_mul steps plus
  simpa only [divisionXorCalls] using scaled

def squareDivisionXorCalls (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (value : List Word) : Nat :=
  divisionXorCalls (schoolbookMultiply value value) modulus nonempty

def squareDivisionXorCap (width : Nat) : Nat :=
  (2 * width) * (width + 1)

theorem square_division_xor_calls_le_cap (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (width : Nat)
    (modulusBound : modulus.length ≤ width)
    (valueBound : value.length ≤ width) :
    squareDivisionXorCalls modulus nonempty value ≤
      squareDivisionXorCap width := by
  have calls := division_xor_calls_le
    (schoolbookMultiply value value) modulus nonempty
  have productLength := schoolbook_length_le value value
  have dividendBound : (schoolbookMultiply value value).length ≤ 2 * width := by
    omega
  have plus := Nat.add_le_add_right modulusBound 1
  have scaled := Nat.mul_le_mul dividendBound plus
  exact calls.trans (by simpa only [squareDivisionXorCalls,
    squareDivisionXorCap] using scaled)

def sourceRoundSquareDivisionXors (state : State) : Nat :=
  let work := squareIterWork
    (squareDivisionXorCalls state.algebra.current state.algebra.currentNonempty)
    state.algebra.current state.algebra.currentNonempty 128 state.cached
  if layer state = [1] then 4 * work else 8 * work

theorem source_round_square_division_xors_le (state : State)
    (cache : CacheWidth state) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    sourceRoundSquareDivisionXors state ≤
      8 * (128 * squareDivisionXorCap width) := by
  let work := squareIterWork
    (squareDivisionXorCalls state.algebra.current state.algebra.currentNonempty)
    state.algebra.current state.algebra.currentNonempty 128 state.cached
  have iter : work ≤ 128 * squareDivisionXorCap width :=
    square_iter_work_le
      (squareDivisionXorCalls state.algebra.current state.algebra.currentNonempty)
      state.algebra.current state.cached state.algebra.currentNonempty
      128 width (squareDivisionXorCap width) currentBound
      (Nat.le_of_lt cache)
      (fun v bound => square_division_xor_calls_le_cap
        state.algebra.current v state.algebra.currentNonempty width
        currentBound bound)
  change (if layer state = [1] then 4 * work else 8 * work) ≤
    8 * (128 * squareDivisionXorCap width)
  split_ifs
  · omega
  · exact Nat.mul_le_mul_left 8 iter

def sourceLoopSquareDivisionXors (state : State) : Nat := by
  if active : Running state then
    exact sourceRoundSquareDivisionXors state +
      sourceLoopSquareDivisionXors (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem source_loop_square_division_xors_le (state : State)
    (cache : CacheWidth state) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    sourceLoopSquareDivisionXors state ≤ (loop state).rounds *
      (8 * (128 * squareDivisionXorCap width)) := by
  rw [sourceLoopSquareDivisionXors, loop]
  split
  · rename_i active
    have nextWidth := step_cache_width state
    have nextBound := (step_current_length_le state).trans currentBound
    have later := source_loop_square_division_xors_le (step state)
      nextWidth width nextBound
    have current := source_round_square_division_xors_le state cache width currentBound
    change sourceRoundSquareDivisionXors state +
      sourceLoopSquareDivisionXors (step state) ≤
      ((loop (step state)).rounds + 1) *
        (8 * (128 * squareDivisionXorCap width))
    rw [Nat.add_mul]
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def sourceSquareDivisionXorSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      sourceLoopSquareDivisionXors
        (stateFor entry (good entry List.mem_cons_self)) +
        sourceSquareDivisionXorSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem source_square_division_xor_sum_le_round_sum (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      sourceSquareDivisionXorSum entries good ≤ roundSum entries good *
        (8 * (128 * squareDivisionXorCap width)) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [sourceSquareDivisionXorSum, roundSum]
  | cons entry rest ih =>
      intro good width weightBound
      let first := good entry List.mem_cons_self
      let laterGood : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem _ member)
      have restBound : SquareFreeDegreeBudget63.weight rest + 1 ≤ width := by
        have smaller : SquareFreeDegreeBudget63.weight rest ≤
            SquareFreeDegreeBudget63.weight (entry :: rest) := by
          simp only [SquareFreeDegreeBudget63.weight]
          omega
        omega
      have firstWidth : entry.1.length ≤ width :=
        (layer_length_le_weight_add_one entry rest first).trans weightBound
      have cache : CacheWidth (stateFor entry first) := by
        unfold stateFor
        exact initial_cache_width entry.1
          (trimWords_nonempty_of_denote_nonzero _ first.1.ne_zero)
          first.1 first.2.2.1 first.2.1
      have currentWidth : (stateFor entry first).algebra.current.length ≤ width := by
        change entry.1.length ≤ width
        exact firstWidth
      have current := source_loop_square_division_xors_le
        (stateFor entry first) cache width currentWidth
      have later := ih laterGood width restBound
      simp only [sourceSquareDivisionXorSum, roundSum]
      rw [Nat.add_mul]
      omega

def totalSquareDivisionXors (input : SquareFreeSource63.Input) : Nat :=
  sourceSquareDivisionXorSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_square_division_xors_le_degree
    (input : SquareFreeSource63.Input) :
    totalSquareDivisionXors input ≤ (denote input.value).natDegree *
      (8 * (128 * squareDivisionXorCap ((denote input.value).natDegree + 1))) := by
  have work := source_square_division_xor_sum_le_round_sum
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (8 * (128 * squareDivisionXorCap ((denote input.value).natDegree + 1))) rounds
  simpa only [totalSquareDivisionXors, totalRounds] using work.trans scaled

def totalKnownWithSquareXorBits (input : SquareFreeSource63.Input) : Nat :=
  totalKnownXorBits input + 128 * totalSquareDivisionXors input

theorem total_known_with_square_xor_bits_le_degree
    (input : SquareFreeSource63.Input) :
    totalKnownWithSquareXorBits input ≤ (denote input.value).natDegree *
      (128 * ((7 * 2) +
        8 * (128 * (((denote input.value).natDegree + 1) *
          ((denote input.value).natDegree + 1))))) +
        (denote input.value).natDegree * 128 * (8 * (128 * squareDivisionXorCap
          ((denote input.value).natDegree + 1))) := by
  have known := total_known_xor_bits_le_degree input
  have square := total_square_division_xors_le_degree input
  have scaled := Nat.mul_le_mul_left 128 square
  unfold totalKnownWithSquareXorBits
  calc
    _ ≤ (denote input.value).natDegree *
          (128 * ((7 * 2) +
            8 * (128 * (((denote input.value).natDegree + 1) *
              ((denote input.value).natDegree + 1))))) +
        128 * ((denote input.value).natDegree *
          (8 * (128 * squareDivisionXorCap
            ((denote input.value).natDegree + 1)))) :=
      Nat.add_le_add known scaled
    _ = _ := by ring

end Cryptopals.PolynomialDdfSquareDivisionXorBudget63
