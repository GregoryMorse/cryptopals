import PolynomialDdfSquareDivisionXorBudget63
import PolynomialDdfDivisionCellBudget63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Bound the coefficient XOR calls in the two direct divisions of each
nonunit cached-DDF round and the initial division for each square-free layer.
The count is charged from the source-shaped counted division loop; it is an
upper bound on calls, not an exact machine instruction trace. -/
namespace Cryptopals.PolynomialDdfDirectDivisionXorBudget63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordTraceLength63
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 PolynomialDdfGcdCellBudget63
open PolynomialDdfDivisionCellBudget63
open PolynomialDdfSquareDivisionXorBudget63

abbrev Word := GF128Bit.Word

def divisionXorCap (width : Nat) : Nat :=
  width * (width + 1)

theorem division_xor_calls_le_cap (dividend divisor : List Word)
    (nonempty : trimWords divisor ≠ []) (width : Nat)
    (dividendBound : dividend.length ≤ width)
    (divisorBound : divisor.length ≤ width) :
    divisionXorCalls dividend divisor nonempty ≤ divisionXorCap width := by
  have source := division_xor_calls_le dividend divisor nonempty
  have plus := Nat.add_le_add_right divisorBound 1
  exact source.trans (by
    simpa only [divisionXorCap] using Nat.mul_le_mul dividendBound plus)

def currentDivisionXors (state : State) : Nat :=
  if layer state = [1] then 0
  else divisionXorCalls state.algebra.current (layer state) (layer_nonempty state)

def cacheDivisionXors (state : State) : Nat :=
  if layer state = [1] then 0
  else divisionXorCalls
    (DdfCachedArithmetic63.advance state.algebra.current
      state.algebra.currentNonempty state.cached)
    (nextCurrent state) (nextCurrent_nonempty state)

theorem current_division_xors_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    currentDivisionXors state ≤ divisionXorCap (width + 2) := by
  unfold currentDivisionXors
  split_ifs with unit
  · exact Nat.zero_le _
  · have divisorBound := layer_length_le state width currentBound
    have dividendBound : state.algebra.current.length ≤ width + 2 := by omega
    exact division_xor_calls_le_cap _ _ _ (width + 2)
      dividendBound divisorBound

theorem cache_division_xors_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    cacheDivisionXors state ≤ divisionXorCap (width + 2) := by
  unfold cacheDivisionXors
  split_ifs with unit
  · exact Nat.zero_le _
  · have advanced := advance_length_lt state.algebra.current state.cached
      state.algebra.currentNonempty
    have newCurrent := step_current_length_le state
    have divisorBound : (nextCurrent state).length ≤ width + 2 := by
      change (nextCurrent state).length ≤ state.algebra.current.length at newCurrent
      omega
    have dividendBound :
        (DdfCachedArithmetic63.advance state.algebra.current
          state.algebra.currentNonempty state.cached).length ≤ width + 2 := by
      omega
    exact division_xor_calls_le_cap _ _ _ (width + 2)
      dividendBound divisorBound

def roundDivisionXors (state : State) : Nat :=
  currentDivisionXors state + cacheDivisionXors state

theorem round_division_xors_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    roundDivisionXors state ≤ 2 * divisionXorCap (width + 2) := by
  have first := current_division_xors_le state width currentBound
  have second := cache_division_xors_le state width currentBound
  unfold roundDivisionXors
  omega

def loopDivisionXors (state : State) : Nat := by
  if active : Running state then
    exact roundDivisionXors state + loopDivisionXors (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_division_xors_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    loopDivisionXors state ≤ (loop state).rounds *
      (2 * divisionXorCap (width + 2)) := by
  rw [loopDivisionXors, loop]
  split
  · rename_i active
    have nextBound := (step_current_length_le state).trans currentBound
    have later := loop_division_xors_le (step state) width nextBound
    have current := round_division_xors_le state width currentBound
    change roundDivisionXors state + loopDivisionXors (step state) ≤
      ((loop (step state)).rounds + 1) * (2 * divisionXorCap (width + 2))
    rw [Nat.add_mul]
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def divisionXorSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      loopDivisionXors (stateFor entry (good entry List.mem_cons_self)) +
        divisionXorSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

theorem division_xor_sum_le_round_sum (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      divisionXorSum entries good ≤ roundSum entries good *
        (2 * divisionXorCap (width + 2)) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [divisionXorSum, roundSum]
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
      have currentWidth : (stateFor entry first).algebra.current.length ≤ width := by
        change entry.1.length ≤ width
        exact firstWidth
      have current := loop_division_xors_le (stateFor entry first) width currentWidth
      have later := ih laterGood width restBound
      simp only [divisionXorSum, roundSum]
      rw [Nat.add_mul]
      omega

def totalDivisionXors (input : SquareFreeSource63.Input) : Nat :=
  divisionXorSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_division_xors_le_degree (input : SquareFreeSource63.Input) :
    totalDivisionXors input ≤ (denote input.value).natDegree *
      (2 * divisionXorCap ((denote input.value).natDegree + 3)) := by
  have work := division_xor_sum_le_round_sum
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (2 * divisionXorCap ((denote input.value).natDegree + 1 + 2)) rounds
  simpa only [totalDivisionXors, totalRounds, Nat.add_assoc, Nat.reduceAdd] using
    work.trans scaled

def initialDivisionXors (entry : Layer)
    (good : SquareFreeSource63.Good entry) : Nat :=
  divisionXorCalls [0, 1] entry.1
    (trimWords_nonempty_of_denote_nonzero _ good.1.ne_zero)

theorem initial_division_xors_le (entry : Layer)
    (good : SquareFreeSource63.Good entry) (width : Nat)
    (entryBound : entry.1.length ≤ width) :
    initialDivisionXors entry good ≤ divisionXorCap (width + 2) := by
  have dividendBound : ([0, 1] : List Word).length ≤ width + 2 := by simp
  have divisorBound : entry.1.length ≤ width + 2 := by omega
  exact division_xor_calls_le_cap _ _ _ (width + 2)
    dividendBound divisorBound

def initialXorSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      initialDivisionXors entry (good entry List.mem_cons_self) +
        initialXorSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

theorem initial_xor_sum_le_length (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      initialXorSum entries good ≤ entries.length * divisionXorCap (width + 2) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [initialXorSum]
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
      have current := initial_division_xors_le entry first width firstWidth
      have later := ih laterGood width restBound
      simp only [initialXorSum, List.length_cons, Nat.succ_mul]
      omega

def totalInitialDivisionXors (input : SquareFreeSource63.Input) : Nat :=
  initialXorSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_initial_division_xors_le_degree
    (input : SquareFreeSource63.Input) :
    totalInitialDivisionXors input ≤ (denote input.value).natDegree *
      divisionXorCap ((denote input.value).natDegree + 3) := by
  have work := initial_xor_sum_le_length
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have count := SquareFreeDegreeBudget63.run_layer_bound input
  have scaled := Nat.mul_le_mul_right
    (divisionXorCap ((denote input.value).natDegree + 1 + 2)) count
  simpa only [totalInitialDivisionXors, Nat.add_assoc, Nat.reduceAdd] using
    work.trans scaled

def totalDirectDivisionXors (input : SquareFreeSource63.Input) : Nat :=
  totalInitialDivisionXors input + totalDivisionXors input

theorem total_direct_division_xors_le_degree
    (input : SquareFreeSource63.Input) :
    totalDirectDivisionXors input ≤ (denote input.value).natDegree *
      (3 * divisionXorCap ((denote input.value).natDegree + 3)) := by
  have initial := total_initial_division_xors_le_degree input
  have rounds := total_division_xors_le_degree input
  unfold totalDirectDivisionXors
  calc
    _ ≤ (denote input.value).natDegree *
        divisionXorCap ((denote input.value).natDegree + 3) +
        (denote input.value).natDegree *
          (2 * divisionXorCap ((denote input.value).natDegree + 3)) :=
      Nat.add_le_add initial rounds
    _ = _ := by ring

def totalKnownWithDirectXorBits (input : SquareFreeSource63.Input) : Nat :=
  totalKnownWithSquareXorBits input + 128 * totalDirectDivisionXors input

theorem total_known_with_direct_xor_bits_le_degree
    (input : SquareFreeSource63.Input) :
    totalKnownWithDirectXorBits input ≤
      (denote input.value).natDegree *
        (128 * ((7 * 2) +
          8 * (128 * (((denote input.value).natDegree + 1) *
            ((denote input.value).natDegree + 1))))) +
      (denote input.value).natDegree * 128 *
        (8 * (128 * squareDivisionXorCap
          ((denote input.value).natDegree + 1))) +
      (denote input.value).natDegree * 128 *
        (3 * divisionXorCap ((denote input.value).natDegree + 3)) := by
  have known := total_known_with_square_xor_bits_le_degree input
  have direct := total_direct_division_xors_le_degree input
  have scaled := Nat.mul_le_mul_left 128 direct
  unfold totalKnownWithDirectXorBits
  calc
    _ ≤ (denote input.value).natDegree *
          (128 * ((7 * 2) +
            8 * (128 * (((denote input.value).natDegree + 1) *
              ((denote input.value).natDegree + 1))))) +
        (denote input.value).natDegree * 128 *
          (8 * (128 * squareDivisionXorCap
            ((denote input.value).natDegree + 1))) +
        128 * ((denote input.value).natDegree *
          (3 * divisionXorCap ((denote input.value).natDegree + 3))) :=
      Nat.add_le_add known scaled
    _ = _ := by ring

end Cryptopals.PolynomialDdfDirectDivisionXorBudget63
