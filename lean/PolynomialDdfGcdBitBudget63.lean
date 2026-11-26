import PolynomialDdfSquareDivisionBitBudget63
import GF128WordGCDBitWork63
import GF128WordMonicBitWork63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Fixed-width field bit work for the cached DDF bucket GCD, including
Euclidean divisions and final monic normalization. The source-shaped call
tree charges three bucket evaluations in a unit round and seven otherwise. -/
namespace Cryptopals.PolynomialDdfGcdBitBudget63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordDivisionBitWork63 GF128WordGCDBitWork63
open GF128WordMonicBitWork63 GF128WordGCDCellWork63
open GF128WordMonicGCDWork63
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 PolynomialDdfGcdCellBudget63
open PolynomialDdfSchoolbookBudget63
open PolynomialDdfDirectDivisionBitBudget63
open PolynomialDdfSquareDivisionBitBudget63

abbrev Word := GF128Bit.Word

def monicGcdWithBitWork (left right : List Word) : List Word × Nat :=
  let gcd := gcdWordsWithDivisionBitWork left right
  let normalized := monicWordsWithBitWork gcd.1
  (normalized.result, gcd.2 + normalized.bitCharge)

theorem monic_gcd_bit_result (left right : List Word) :
    (monicGcdWithBitWork left right).1 = monicGcdWords left right := by
  simp only [monicGcdWithBitWork, monic_bit_result,
    gcd_words_division_bit_result, monicGcdWords]

def gcdBitCap (width : Nat) : Nat :=
  width * (width * ((width + 514) * BitCap)) +
    (width + 256) * BitCap

theorem monic_gcd_bit_charge_le (left right : List Word) (width : Nat)
    (leftBound : left.length ≤ width)
    (rightBound : right.length ≤ width) :
    (monicGcdWithBitWork left right).2 ≤ gcdBitCap width := by
  have maxBound : max left.length right.length ≤ width :=
    max_le leftBound rightBound
  have euclid := gcd_words_division_bit_charge_le left right
  have gcdLength := gcd_words_result_length_le left right
  rw [gcd_words_with_cells_result] at gcdLength
  have countedLength : (gcdWordsWithDivisionBitWork left right).1.length ≤ width := by
    rw [gcd_words_division_bit_result]
    exact gcdLength.trans maxBound
  have normalized := monic_bit_charge_le_length
    (gcdWordsWithDivisionBitWork left right).1
  have maxPlus := Nat.add_le_add_right maxBound 514
  have maxScaled := Nat.mul_le_mul_right BitCap maxPlus
  have inner := Nat.mul_le_mul maxBound maxScaled
  have euclidScaled := Nat.mul_le_mul rightBound inner
  have normalizedPlus := Nat.add_le_add_right countedLength 256
  have normalizedScaled := Nat.mul_le_mul_right BitCap normalizedPlus
  have euclidCap := euclid.trans euclidScaled
  have normalizedCap :
      (monicWordsWithBitWork (gcdWordsWithDivisionBitWork left right).1).bitCharge ≤
        (width + 256) * BitCap :=
    normalized.trans (by simpa only [BitCap] using normalizedScaled)
  simpa only [monicGcdWithBitWork, gcdBitCap] using
    Nat.add_le_add euclidCap normalizedCap

def bucketGcdBits (state : State) : Nat :=
  (monicGcdWithBitWork state.algebra.current
    (addWords (DdfCachedArithmetic63.advance state.algebra.current
      state.algebra.currentNonempty state.cached) [0, 1])).2

theorem bucket_gcd_bit_result (state : State) :
    (monicGcdWithBitWork state.algebra.current
      (addWords (DdfCachedArithmetic63.advance state.algebra.current
        state.algebra.currentNonempty state.cached) [0, 1])).1 = layer state := by
  exact monic_gcd_bit_result _ _

theorem bucket_gcd_bits_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    bucketGcdBits state ≤ gcdBitCap (width + 2) := by
  have advanced := advance_length_lt state.algebra.current state.cached
    state.algebra.currentNonempty
  have rightLength := add_x_length_le
    (DdfCachedArithmetic63.advance state.algebra.current
      state.algebra.currentNonempty state.cached)
  have rightBound :
      (addWords (DdfCachedArithmetic63.advance state.algebra.current
        state.algebra.currentNonempty state.cached) [0, 1]).length ≤ width + 2 := by
    omega
  have leftBound : state.algebra.current.length ≤ width + 2 := by omega
  exact monic_gcd_bit_charge_le _ _ (width + 2) leftBound rightBound

def sourceRoundGcdBits (state : State) : Nat :=
  if layer state = [1] then 3 * bucketGcdBits state
  else 7 * bucketGcdBits state

theorem source_round_gcd_bits_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    sourceRoundGcdBits state ≤ 7 * gcdBitCap (width + 2) := by
  have cost := bucket_gcd_bits_le state width currentBound
  unfold sourceRoundGcdBits
  split_ifs
  · omega
  · exact Nat.mul_le_mul_left 7 cost

def sourceLoopGcdBits (state : State) : Nat := by
  if active : Running state then
    exact sourceRoundGcdBits state + sourceLoopGcdBits (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem source_loop_gcd_bits_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    sourceLoopGcdBits state ≤ (loop state).rounds *
      (7 * gcdBitCap (width + 2)) := by
  rw [sourceLoopGcdBits, loop]
  split
  · rename_i active
    have nextBound := (step_current_length_le state).trans currentBound
    have later := source_loop_gcd_bits_le (step state) width nextBound
    have current := source_round_gcd_bits_le state width currentBound
    change sourceRoundGcdBits state + sourceLoopGcdBits (step state) ≤
      ((loop (step state)).rounds + 1) * (7 * gcdBitCap (width + 2))
    rw [Nat.add_mul]
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def sourceGcdBitSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      sourceLoopGcdBits (stateFor entry (good entry List.mem_cons_self)) +
        sourceGcdBitSum rest
          (fun later member => good later (List.mem_cons_of_mem _ member))

theorem source_gcd_bit_sum_le_round_sum (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      sourceGcdBitSum entries good ≤ roundSum entries good *
        (7 * gcdBitCap (width + 2)) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [sourceGcdBitSum, roundSum]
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
      have current := source_loop_gcd_bits_le (stateFor entry first)
        width currentWidth
      have later := ih laterGood width restBound
      simp only [sourceGcdBitSum, roundSum]
      rw [Nat.add_mul]
      omega

def totalGcdBits (input : SquareFreeSource63.Input) : Nat :=
  sourceGcdBitSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_gcd_bits_le_degree (input : SquareFreeSource63.Input) :
    totalGcdBits input ≤ (denote input.value).natDegree *
      (7 * gcdBitCap ((denote input.value).natDegree + 3)) := by
  have work := source_gcd_bit_sum_le_round_sum
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (7 * gcdBitCap ((denote input.value).natDegree + 1 + 2)) rounds
  simpa only [totalGcdBits, totalRounds, Nat.add_assoc, Nat.reduceAdd] using
    work.trans scaled

def totalDdfBits (input : SquareFreeSource63.Input) : Nat :=
  totalSchoolbookBits input + totalAllDivisionBits input + totalGcdBits input

theorem total_ddf_bits_le_degree (input : SquareFreeSource63.Input) :
    totalDdfBits input ≤ (denote input.value).natDegree *
      (8 * (128 * schoolbookBitCap ((denote input.value).natDegree + 1)) +
        4 * divisionBitCap ((denote input.value).natDegree + 3) +
        8 * (128 * squareDivisionBitCap ((denote input.value).natDegree + 1)) +
        7 * gcdBitCap ((denote input.value).natDegree + 3)) := by
  have schoolbook := total_schoolbook_bits_le_degree input
  have divisions := total_all_division_bits_le_degree input
  have gcd := total_gcd_bits_le_degree input
  unfold totalDdfBits
  calc
    _ ≤ (denote input.value).natDegree *
          (8 * (128 * schoolbookBitCap ((denote input.value).natDegree + 1))) +
        (denote input.value).natDegree *
          (4 * divisionBitCap ((denote input.value).natDegree + 3) +
            8 * (128 * squareDivisionBitCap ((denote input.value).natDegree + 1))) +
        (denote input.value).natDegree *
          (7 * gcdBitCap ((denote input.value).natDegree + 3)) :=
      Nat.add_le_add (Nat.add_le_add schoolbook divisions) gcd
    _ = _ := by ring

end Cryptopals.PolynomialDdfGcdBitBudget63
