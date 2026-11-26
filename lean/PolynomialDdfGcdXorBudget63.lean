import GF128WordGCDXorWork63
import PolynomialDdfDirectDivisionXorBudget63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Charge the manual Euclidean division XOR calls in every cached-DDF
bucket GCD, across all square-free layers. -/
namespace Cryptopals.PolynomialDdfGcdXorBudget63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open SquareFreeSource63 PolynomialDdfDegreeBudget63
open DdfCachedState63 DdfCachedLoop63 DdfCachedSquareWork63
open PolynomialDdfSquareCellBudget63 PolynomialDdfGcdCellBudget63
open PolynomialDdfSquareDivisionXorBudget63
open PolynomialDdfDirectDivisionXorBudget63
open GF128WordGCDXorWork63

abbrev Word := GF128Bit.Word

def bucketGcdXors (state : State) : Nat :=
  (gcdWordsWithXors state.algebra.current
    (addWords (DdfCachedArithmetic63.advance state.algebra.current
      state.algebra.currentNonempty state.cached) [0, 1])).2

theorem bucket_gcd_xors_result (state : State) :
    monicWords (gcdWordsWithXors state.algebra.current
      (addWords (DdfCachedArithmetic63.advance state.algebra.current
        state.algebra.currentNonempty state.cached) [0, 1])).1 = layer state := by
  simp only [gcd_words_with_xors_result, layer,
    DdfCachedArithmetic63.bucket, monicGcdWords]

def gcdXorCap (width : Nat) : Nat :=
  width * GF128WordGCDXorWork63.divisionXorCap width

theorem bucket_gcd_xors_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    bucketGcdXors state ≤ gcdXorCap (width + 2) := by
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
  have source := gcd_words_with_xors_le state.algebra.current
    (addWords (DdfCachedArithmetic63.advance state.algebra.current
      state.algebra.currentNonempty state.cached) [0, 1])
  have maxBound :
      max state.algebra.current.length
        (addWords (DdfCachedArithmetic63.advance state.algebra.current
          state.algebra.currentNonempty state.cached) [0, 1]).length ≤ width + 2 :=
    max_le leftBound rightBound
  have capBound :
      GF128WordGCDXorWork63.divisionXorCap
        (max state.algebra.current.length
          (addWords (DdfCachedArithmetic63.advance state.algebra.current
            state.algebra.currentNonempty state.cached) [0, 1]).length) ≤
      GF128WordGCDXorWork63.divisionXorCap (width + 2) := by
    simp only [GF128WordGCDXorWork63.divisionXorCap]
    gcongr
  unfold bucketGcdXors gcdXorCap
  exact source.trans (Nat.mul_le_mul rightBound capBound)

def loopGcdXors (state : State) : Nat := by
  if active : Running state then
    exact bucketGcdXors state + loopGcdXors (step state)
  else exact 0
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

theorem loop_gcd_xors_le (state : State) (width : Nat)
    (currentBound : state.algebra.current.length ≤ width) :
    loopGcdXors state ≤ (loop state).rounds * gcdXorCap (width + 2) := by
  rw [loopGcdXors, loop]
  split
  · rename_i active
    have nextBound := (step_current_length_le state).trans currentBound
    have later := loop_gcd_xors_le (step state) width nextBound
    have current := bucket_gcd_xors_le state width currentBound
    change bucketGcdXors state + loopGcdXors (step state) ≤
      ((loop (step state)).rounds + 1) * gcdXorCap (width + 2)
    rw [Nat.add_mul]
    omega
  · exact Nat.zero_le _
  termination_by measure state
  decreasing_by
    all_goals
      apply measure_decreases
      assumption

def gcdXorSum : (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      loopGcdXors (stateFor entry (good entry List.mem_cons_self)) +
        gcdXorSum rest (fun later member => good later (List.mem_cons_of_mem _ member))

theorem gcd_xor_sum_le_round_sum (entries : List Layer) :
    ∀ (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
      (width : Nat),
      SquareFreeDegreeBudget63.weight entries + 1 ≤ width →
      gcdXorSum entries good ≤ roundSum entries good * gcdXorCap (width + 2) := by
  induction entries with
  | nil =>
      intro good width bound
      simp [gcdXorSum, roundSum]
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
      have current := loop_gcd_xors_le (stateFor entry first) width currentWidth
      have later := ih laterGood width restBound
      simp only [gcdXorSum, roundSum]
      rw [Nat.add_mul]
      omega

def totalGcdXors (input : SquareFreeSource63.Input) : Nat :=
  gcdXorSum (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem total_gcd_xors_le_degree (input : SquareFreeSource63.Input) :
    totalGcdXors input ≤ (denote input.value).natDegree *
      gcdXorCap ((denote input.value).natDegree + 3) := by
  have work := gcd_xor_sum_le_round_sum
    (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)
    ((denote input.value).natDegree + 1)
    (by rw [SquareFreeDegreeBudget63.run_weight])
  have rounds := total_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (gcdXorCap ((denote input.value).natDegree + 1 + 2)) rounds
  simpa only [totalGcdXors, totalRounds, Nat.add_assoc, Nat.reduceAdd] using
    work.trans scaled

def totalNamedXorBits (input : SquareFreeSource63.Input) : Nat :=
  totalKnownWithDirectXorBits input + 128 * totalGcdXors input

theorem total_named_xor_bits_le_degree (input : SquareFreeSource63.Input) :
    totalNamedXorBits input ≤
      (denote input.value).natDegree *
        (128 * ((7 * 2) +
          8 * (128 * (((denote input.value).natDegree + 1) *
            ((denote input.value).natDegree + 1))))) +
      (denote input.value).natDegree * 128 *
        (8 * (128 * squareDivisionXorCap
          ((denote input.value).natDegree + 1))) +
      (denote input.value).natDegree * 128 *
        (3 * PolynomialDdfDirectDivisionXorBudget63.divisionXorCap
          ((denote input.value).natDegree + 3)) +
      (denote input.value).natDegree * 128 *
        gcdXorCap ((denote input.value).natDegree + 3) := by
  have known := total_known_with_direct_xor_bits_le_degree input
  have gcd := total_gcd_xors_le_degree input
  have scaled := Nat.mul_le_mul_left 128 gcd
  unfold totalNamedXorBits
  calc
    _ ≤ (denote input.value).natDegree *
          (128 * ((7 * 2) +
            8 * (128 * (((denote input.value).natDegree + 1) *
              ((denote input.value).natDegree + 1))))) +
        (denote input.value).natDegree * 128 *
          (8 * (128 * squareDivisionXorCap
            ((denote input.value).natDegree + 1))) +
        (denote input.value).natDegree * 128 *
          (3 * PolynomialDdfDirectDivisionXorBudget63.divisionXorCap
            ((denote input.value).natDegree + 3)) +
        128 * ((denote input.value).natDegree *
          gcdXorCap ((denote input.value).natDegree + 3)) :=
      Nat.add_le_add known scaled
    _ = _ := by ring

end Cryptopals.PolynomialDdfGcdXorBudget63
