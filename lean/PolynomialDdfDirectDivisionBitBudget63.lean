import PolynomialDdfSchoolbookBudget63
import GF128WordDivisionBitWork63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Fixed-width field bit work in the direct cached-DDF divisions. The
nonunit source branch evaluates the bucket quotient twice and the cache
remainder once; initialization divides X once per square-free layer. The
separate divisions inside the 128 modular squares are priced elsewhere. -/
namespace Cryptopals.PolynomialDdfDirectDivisionBitBudget63

open GF128WordPolynomial GF128WordDivision
open GF128WordDivisionBitWork63
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 PolynomialDdfDivisionCellBudget63

abbrev Word := GF128Bit.Word

def divisionBits (dividend divisor : List Word)
    (nonempty : trimWords divisor ≠ []) : Nat :=
  (divideWordsWithBitWork dividend divisor nonempty).bitCharge

def divisionBitCap (width : Nat) : Nat :=
  width * ((width + 514) * BitCap)

theorem division_bits_le_cap (dividend divisor : List Word)
    (nonempty : trimWords divisor ≠ []) (width : Nat)
    (dividendBound : dividend.length ≤ width)
    (divisorBound : divisor.length ≤ width) :
    divisionBits dividend divisor nonempty ≤ divisionBitCap width := by
  have source := divide_words_bit_charge_le dividend divisor nonempty
  have divisorScaled := Nat.mul_le_mul_right BitCap
    (Nat.add_le_add_right divisorBound 514)
  have scaled := Nat.mul_le_mul dividendBound divisorScaled
  exact source.trans (by simpa only [divisionBits, divisionBitCap] using scaled)

def currentDivisionBits (state : State) : Nat :=
  if layer state = [1] then 0
  else divisionBits state.algebra.current (layer state) (layer_nonempty state)

def cacheDivisionBits (state : State) : Nat :=
  if layer state = [1] then 0
  else divisionBits
    (DdfCachedArithmetic63.advance state.algebra.current
      state.algebra.currentNonempty state.cached)
    (nextCurrent state) (nextCurrent_nonempty state)

theorem current_division_bits_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    currentDivisionBits state ≤ divisionBitCap (width + 2) := by
  unfold currentDivisionBits
  split_ifs with unit
  · exact Nat.zero_le _
  · have divisorBound := layer_length_le state width currentBound
    have dividendBound : state.algebra.current.length ≤ width + 2 := by omega
    exact division_bits_le_cap _ _ _ (width + 2)
      dividendBound divisorBound

theorem cache_division_bits_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    cacheDivisionBits state ≤ divisionBitCap (width + 2) := by
  unfold cacheDivisionBits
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
    exact division_bits_le_cap _ _ _ (width + 2)
      dividendBound divisorBound

def sourceRoundDivisionBits (state : State) : Nat :=
  2 * currentDivisionBits state + cacheDivisionBits state

theorem source_round_division_bits_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    sourceRoundDivisionBits state ≤ 3 * divisionBitCap (width + 2) := by
  have first := current_division_bits_le state width currentBound
  have second := cache_division_bits_le state width currentBound
  unfold sourceRoundDivisionBits
  omega

def sourceLoopDivisionBits (state : State) : Nat := by
  if active : Running state then
    exact sourceRoundDivisionBits state + sourceLoopDivisionBits (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem source_loop_division_bits_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    sourceLoopDivisionBits state ≤ (loop state).rounds *
      (3 * divisionBitCap (width + 2)) := by
  rw [sourceLoopDivisionBits, loop]
  split
  · rename_i active
    have nextBound := (step_current_length_le state).trans currentBound
    have later := source_loop_division_bits_le (step state) width nextBound
    have current := source_round_division_bits_le state width currentBound
    change sourceRoundDivisionBits state + sourceLoopDivisionBits (step state) ≤
      ((loop (step state)).rounds + 1) * (3 * divisionBitCap (width + 2))
    rw [Nat.add_mul]
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def sourceDivisionBitSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      sourceLoopDivisionBits (stateFor entry (good entry List.mem_cons_self)) +
        sourceDivisionBitSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem source_division_bit_sum_le_round_sum (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      sourceDivisionBitSum entries good ≤ roundSum entries good *
        (3 * divisionBitCap (width + 2)) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [sourceDivisionBitSum, roundSum]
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
      have current := source_loop_division_bits_le (stateFor entry first)
        width currentWidth
      have later := ih laterGood width restBound
      simp only [sourceDivisionBitSum, roundSum]
      rw [Nat.add_mul]
      omega

def initialDivisionBits (entry : Layer)
    (good : SquareFreeSource63.Good entry) : Nat :=
  divisionBits [0, 1] entry.1
    (trimWords_nonempty_of_denote_nonzero _ good.1.ne_zero)

theorem initial_division_bits_le (entry : Layer)
    (good : SquareFreeSource63.Good entry) (width : Nat)
    (entryBound : entry.1.length ≤ width) :
    initialDivisionBits entry good ≤ divisionBitCap (width + 2) := by
  have dividendBound : ([0, 1] : List Word).length ≤ width + 2 := by simp
  have divisorBound : entry.1.length ≤ width + 2 := by omega
  exact division_bits_le_cap _ _ _ (width + 2)
    dividendBound divisorBound

def initialDivisionBitSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      initialDivisionBits entry (good entry List.mem_cons_self) +
        initialDivisionBitSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem initial_division_bit_sum_le_length (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      initialDivisionBitSum entries good ≤ entries.length * divisionBitCap (width + 2) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [initialDivisionBitSum]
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
      have current := initial_division_bits_le entry first width firstWidth
      have later := ih laterGood width restBound
      simp only [initialDivisionBitSum, List.length_cons, Nat.succ_mul]
      omega

def totalDirectDivisionBits (input : SquareFreeSource63.Input) : Nat :=
  initialDivisionBitSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input) +
    sourceDivisionBitSum (SquareFreeSource63.run input).entries
      (SquareFreeSource63.run_good input)

theorem total_direct_division_bits_le_degree
    (input : SquareFreeSource63.Input) :
    totalDirectDivisionBits input ≤ (denote input.value).natDegree *
      (4 * divisionBitCap ((denote input.value).natDegree + 3)) := by
  have initial := initial_division_bit_sum_le_length
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have rounds := source_division_bit_sum_le_round_sum
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have layerCount := SquareFreeDegreeBudget63.run_layer_bound input
  have roundCount := total_rounds_le_degree input
  have initialScaled := Nat.mul_le_mul_right
    (divisionBitCap ((denote input.value).natDegree + 1 + 2)) layerCount
  have roundScaled := Nat.mul_le_mul_right
    (3 * divisionBitCap ((denote input.value).natDegree + 1 + 2)) roundCount
  unfold totalRounds at roundScaled
  simp only [Nat.add_assoc, Nat.reduceAdd] at initial initialScaled rounds roundScaled
  unfold totalDirectDivisionBits
  calc
    _ ≤ (denote input.value).natDegree *
          divisionBitCap ((denote input.value).natDegree + 3) +
        (denote input.value).natDegree *
          (3 * divisionBitCap ((denote input.value).natDegree + 3)) :=
      Nat.add_le_add (initial.trans initialScaled) (rounds.trans roundScaled)
    _ = _ := by ring

end Cryptopals.PolynomialDdfDirectDivisionBitBudget63
