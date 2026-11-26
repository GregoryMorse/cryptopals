import PolynomialDdfDirectDivisionBitBudget63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Fixed-width field bit work in the manual division following each
schoolbook square of the cached DDF Frobenius update. The source call tree
charges four updates in a unit round and eight in a nonunit round. -/
namespace Cryptopals.PolynomialDdfSquareDivisionBitBudget63

open GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open GF128WordDivisionBitWork63 GF128WordSquareModDivisionWork63
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 PolynomialDdfSchoolbookBudget63
open PolynomialDdfDirectDivisionBitBudget63

abbrev Word := GF128Bit.Word

def squareDivisionBits (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (value : List Word) : Nat :=
  (divideWordsWithBitWork (schoolbookMultiply value value)
    modulus nonempty).bitCharge

def squareDivisionBitCap (width : Nat) : Nat :=
  (2 * width) * ((width + 514) * BitCap)

theorem square_division_bits_le_cap (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (width : Nat)
    (modulusBound : modulus.length ≤ width)
    (valueBound : value.length ≤ width) :
    squareDivisionBits modulus nonempty value ≤ squareDivisionBitCap width := by
  have source := divide_words_bit_charge_le
    (schoolbookMultiply value value) modulus nonempty
  have productLength := schoolbook_length_le value value
  have dividendBound : (schoolbookMultiply value value).length ≤ 2 * width := by
    omega
  have divisorScaled := Nat.mul_le_mul_right BitCap
    (Nat.add_le_add_right modulusBound 514)
  have scaled := Nat.mul_le_mul dividendBound divisorScaled
  exact source.trans (by simpa only [squareDivisionBits, squareDivisionBitCap] using scaled)

def sourceRoundSquareDivisionBits (state : State) : Nat :=
  let work := squareIterWork
    (squareDivisionBits state.algebra.current state.algebra.currentNonempty)
    state.algebra.current state.algebra.currentNonempty 128 state.cached
  if layer state = [1] then 4 * work else 8 * work

theorem source_round_square_division_bits_le (state : State)
    (cache : CacheWidth state) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    sourceRoundSquareDivisionBits state ≤
      8 * (128 * squareDivisionBitCap width) := by
  let work := squareIterWork
    (squareDivisionBits state.algebra.current state.algebra.currentNonempty)
    state.algebra.current state.algebra.currentNonempty 128 state.cached
  have iter : work ≤ 128 * squareDivisionBitCap width :=
    square_iter_work_le
      (squareDivisionBits state.algebra.current state.algebra.currentNonempty)
      state.algebra.current state.cached state.algebra.currentNonempty
      128 width (squareDivisionBitCap width) currentBound
      (Nat.le_of_lt cache)
      (fun v bound => square_division_bits_le_cap
        state.algebra.current v state.algebra.currentNonempty width
        currentBound bound)
  change (if layer state = [1] then 4 * work else 8 * work) ≤
    8 * (128 * squareDivisionBitCap width)
  split_ifs
  · omega
  · exact Nat.mul_le_mul_left 8 iter

def sourceLoopSquareDivisionBits (state : State) : Nat := by
  if active : Running state then
    exact sourceRoundSquareDivisionBits state +
      sourceLoopSquareDivisionBits (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem source_loop_square_division_bits_le (state : State)
    (cache : CacheWidth state) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    sourceLoopSquareDivisionBits state ≤ (loop state).rounds *
      (8 * (128 * squareDivisionBitCap width)) := by
  rw [sourceLoopSquareDivisionBits, loop]
  split
  · rename_i active
    have nextWidth := step_cache_width state
    have nextBound := (step_current_length_le state).trans currentBound
    have later := source_loop_square_division_bits_le (step state)
      nextWidth width nextBound
    have current := source_round_square_division_bits_le state cache width currentBound
    change sourceRoundSquareDivisionBits state +
      sourceLoopSquareDivisionBits (step state) ≤
      ((loop (step state)).rounds + 1) *
        (8 * (128 * squareDivisionBitCap width))
    rw [Nat.add_mul]
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def sourceSquareDivisionBitSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      sourceLoopSquareDivisionBits
        (stateFor entry (good entry List.mem_cons_self)) +
        sourceSquareDivisionBitSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem source_square_division_bit_sum_le_round_sum (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      sourceSquareDivisionBitSum entries good ≤ roundSum entries good *
        (8 * (128 * squareDivisionBitCap width)) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [sourceSquareDivisionBitSum, roundSum]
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
      have current := source_loop_square_division_bits_le
        (stateFor entry first) cache width currentWidth
      have later := ih laterGood width restBound
      simp only [sourceSquareDivisionBitSum, roundSum]
      rw [Nat.add_mul]
      omega

def totalSquareDivisionBits (input : SquareFreeSource63.Input) : Nat :=
  sourceSquareDivisionBitSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_square_division_bits_le_degree
    (input : SquareFreeSource63.Input) :
    totalSquareDivisionBits input ≤ (denote input.value).natDegree *
      (8 * (128 * squareDivisionBitCap ((denote input.value).natDegree + 1))) := by
  have work := source_square_division_bit_sum_le_round_sum
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (8 * (128 * squareDivisionBitCap ((denote input.value).natDegree + 1))) rounds
  simpa only [totalSquareDivisionBits, totalRounds] using work.trans scaled

def totalAllDivisionBits (input : SquareFreeSource63.Input) : Nat :=
  totalDirectDivisionBits input + totalSquareDivisionBits input

theorem total_all_division_bits_le_degree
    (input : SquareFreeSource63.Input) :
    totalAllDivisionBits input ≤ (denote input.value).natDegree *
      (4 * divisionBitCap ((denote input.value).natDegree + 3) +
        8 * (128 * squareDivisionBitCap ((denote input.value).natDegree + 1))) := by
  have direct := total_direct_division_bits_le_degree input
  have squares := total_square_division_bits_le_degree input
  unfold totalAllDivisionBits
  calc
    _ ≤ (denote input.value).natDegree *
          (4 * divisionBitCap ((denote input.value).natDegree + 3)) +
        (denote input.value).natDegree *
          (8 * (128 * squareDivisionBitCap ((denote input.value).natDegree + 1))) :=
      Nat.add_le_add direct squares
    _ = _ := by ring

end Cryptopals.PolynomialDdfSquareDivisionBitBudget63
