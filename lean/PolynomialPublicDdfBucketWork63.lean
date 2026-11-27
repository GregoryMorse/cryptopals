import PolynomialPublicDdfSquareWork63
import GF128WordMonicGCDBitWork63
import GF128WordMonicGCDWork63
import GF128WordGCDCellWork63
import GF128WordDivisionBitWork63

set_option autoImplicit false
set_option Elab.async false

/-! Source-shaped public DDF bucket and successor costs: repeated monic
gcd calls plus the exact quotient division after removing each bucket. -/
namespace Cryptopals.PolynomialPublicDdfBucketWork63

open Polynomial GF128WordPolynomial GF128WordDivision GF128WordFrobenius
open GF128WordFactorization GF128WordFullFactorization
open PolynomialPublicDdfSquareSteps63 PolynomialPublicDdfSquareWork63

abbrev Word := GF128Bit.Word
abbrev BitCap := GF128WordDivisionBitWork63.BitCap

theorem add_words_length_le_max (left right : List Word) :
    (addWords left right).length ≤ max left.length right.length := by
  induction left generalizing right with
  | nil => simp [addWords]
  | cons head rest ih =>
      cases right with
      | nil => simp [addWords]
      | cons other tail =>
          have bound := ih tail
          simp only [addWords, List.length_cons]
          omega

theorem square_iter_length_le_max (modulus value : List Word)
    (nonempty : trimWords modulus ≠ []) (steps : Nat) :
    (squareModIter modulus nonempty steps value).length ≤
      max value.length modulus.length := by
  cases steps with
  | zero => simp [squareModIter]
  | succ steps =>
      have reduced := GF128WordTraceLength63.squareModWords_length_lt
        modulus (squareModIter modulus nonempty steps value) nonempty
      have trimmed := GF128WordTraceLength63.trimWords_length_le modulus
      change (squareModWords modulus
        (squareModIter modulus nonempty steps value) nonempty).length ≤
          max value.length modulus.length
      omega

theorem frobenius_difference_length_le (modulus : List Word)
    (nonempty : trimWords modulus ≠ []) (degree : Nat) :
    (frobeniusDifferenceWords modulus nonempty degree).length ≤
      max modulus.length 2 := by
  have first := square_iter_length_le_max modulus ([0, 1] : List Word)
    nonempty (128 * degree)
  have firstBound : (frobeniusModWords modulus nonempty degree).length ≤
      max modulus.length 2 := by
    simpa only [frobeniusModWords, List.length_cons, List.length_nil,
      Nat.zero_add, Nat.reduceAdd, max_comm] using first
  have added := add_words_length_le_max
    (frobeniusModWords modulus nonempty degree) ([0, 1] : List Word)
  change (frobeniusDifferenceWords modulus nonempty degree).length ≤
    max modulus.length 2
  have combine : max (frobeniusModWords modulus nonempty degree).length
      ([0, 1] : List Word).length ≤ max modulus.length 2 := by
    simpa using max_le firstBound (le_max_right modulus.length 2)
  exact added.trans combine

theorem ddf_bucket_length_le_current (state : DDFState)
    (canonical : trimWords state.current = state.current) :
    (ddfBucket state).length ≤ state.current.length := by
  have bucketCanonical : trimWords (ddfBucket state) = ddfBucket state :=
    GF128WordGCD.monicGcdWords_canonical state.current
      (frobeniusDifferenceWords state.current state.currentNonempty state.degree)
  have bucketNonempty : trimWords (ddfBucket state) ≠ [] :=
    degreeBucketWords_nonempty state.current state.currentNonempty state.degree
  have bucketLength := canonical_length_eq_degree_add_one
    (ddfBucket state) bucketNonempty
  rw [bucketCanonical] at bucketLength
  have currentLength := canonical_length_eq_degree_add_one
    state.current state.currentNonempty
  rw [canonical] at currentLength
  have divides : denote (ddfBucket state) ∣ denote state.current :=
    (GF128WordGCD.monicGcdWords_universal state.current
      (frobeniusDifferenceWords state.current
        state.currentNonempty state.degree)).1
  have degreeBound := Polynomial.natDegree_le_of_dvd divides
    state.currentMonic.ne_zero
  omega

def gcdBitCellWork (state : DDFState) : Nat :=
  let difference := frobeniusDifferenceWords state.current
    state.currentNonempty state.degree
  (GF128WordMonicGCDBitWork63.monicGcdWithBitWork
    state.current difference).bitCharge +
    (GF128WordMonicGCDWork63.monicGcdWithWork
      state.current difference).cells

def gcdBitCellCap (width : Nat) : Nat :=
  width * (width * ((width + 514) * BitCap)) +
    (width + 256) * BitCap +
    (width * (width * (width * width + 2 * width + 1)) +
      4 * width)

theorem gcd_bit_cell_work_le_cap (state : DDFState) (width : Nat)
    (currentBound : state.current.length ≤ width)
    (atLeastTwo : 2 ≤ width) :
    gcdBitCellWork state ≤ gcdBitCellCap width := by
  let difference := frobeniusDifferenceWords state.current
    state.currentNonempty state.degree
  have diffBound : difference.length ≤ width := by
    have bound := frobenius_difference_length_le state.current
      state.currentNonempty state.degree
    exact bound.trans (max_le currentBound atLeastTwo)
  have bits := GF128WordMonicGCDBitWork63.monic_gcd_bit_charge_le_width
    state.current difference width currentBound diffBound
  have cells := GF128WordMonicGCDWork63.monic_gcd_cells_le
    state.current difference width currentBound diffBound
  unfold gcdBitCellWork gcdBitCellCap
  exact Nat.add_le_add bits cells

def quotientBitCellWork (state : DDFState) : Nat :=
  let bucket := ddfBucket state
  let nonempty := degreeBucketWords_nonempty state.current
    state.currentNonempty state.degree
  (GF128WordDivisionBitWork63.divideWordsWithBitWork
    state.current bucket nonempty).bitCharge +
    GF128WordGCDCellWork63.divisionCells state.current bucket nonempty

def quotientBitCellCap (width : Nat) : Nat :=
  width * ((width + 514) * BitCap) +
    width * (width * width + 2 * width + 1)

theorem quotient_bit_cell_work_le_cap (state : DDFState) (width : Nat)
    (canonical : trimWords state.current = state.current)
    (currentBound : state.current.length ≤ width) :
    quotientBitCellWork state ≤ quotientBitCellCap width := by
  let bucket := ddfBucket state
  let nonempty := degreeBucketWords_nonempty state.current
    state.currentNonempty state.degree
  have bucketBound : bucket.length ≤ width :=
    (ddf_bucket_length_le_current state canonical).trans currentBound
  have bitSource := GF128WordDivisionBitWork63.divide_words_bit_charge_le
    state.current bucket nonempty
  have bitBound :
      (GF128WordDivisionBitWork63.divideWordsWithBitWork
        state.current bucket nonempty).bitCharge ≤
        width * ((width + 514) * BitCap) := by
    have scaled := Nat.mul_le_mul currentBound
      (Nat.mul_le_mul_right BitCap
        (Nat.add_le_add_right bucketBound 514))
    exact bitSource.trans scaled
  have cells := GF128WordGCDCellWork63.division_cells_le
    state.current bucket nonempty width currentBound bucketBound
  unfold quotientBitCellWork quotientBitCellCap
  exact Nat.add_le_add bitBound cells

def roundBitCellCap (width : Nat) : Nat :=
  3 * gcdBitCellCap width + quotientBitCellCap width

def runBucketBitCellWork : Nat → DDFState → Nat
  | 0, _ => 0
  | rounds + 1, state =>
      3 * gcdBitCellWork state + quotientBitCellWork state +
        runBucketBitCellWork rounds (ddfStep state)

theorem run_bucket_bit_cell_work_le (rounds : Nat) (state : DDFState)
    (width : Nat) (canonical : trimWords state.current = state.current)
    (currentBound : state.current.length ≤ width)
    (atLeastTwo : 2 ≤ width) :
    runBucketBitCellWork rounds state ≤ rounds * roundBitCellCap width := by
  induction rounds generalizing state with
  | zero => simp [runBucketBitCellWork]
  | succ rounds ih =>
      have gcdBound := gcd_bit_cell_work_le_cap state width
        currentBound atLeastTwo
      have quotientBound := quotient_bit_cell_work_le_cap state width
        canonical currentBound
      have nextCanonical := ddf_step_current_canonical state
      have nextLength := ddf_step_current_length_le state canonical
      have tail := ih (ddfStep state) nextCanonical
        (nextLength.trans currentBound)
      have head : 3 * gcdBitCellWork state + quotientBitCellWork state ≤
          roundBitCellCap width := by
        unfold roundBitCellCap
        omega
      simp only [runBucketBitCellWork, Nat.succ_mul]
      omega

def layerBucketBitCellWork :
    (entries : List SquareFreeSource63.Entry) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      runBucketBitCellWork (entry.1.length - 1)
        (stateFor entry (good entry List.mem_cons_self)) +
      layerBucketBitCellWork rest (fun later member =>
        good later (List.mem_cons_of_mem entry member))

theorem layer_bucket_bit_cell_work_le_rounds
    (entries : List SquareFreeSource63.Entry)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry)
    (width : Nat) (atLeastTwo : 2 ≤ width)
    (allWidth : ∀ entry ∈ entries, entry.1.length ≤ width) :
    layerBucketBitCellWork entries good ≤
      degreeSum entries * roundBitCellCap width := by
  induction entries with
  | nil => simp [layerBucketBitCellWork, degreeSum]
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem entry member)
      have currentCanonical : trimWords (stateFor entry first).current =
          (stateFor entry first).current := first.2.1
      have currentBound : (stateFor entry first).current.length ≤ width :=
        allWidth entry List.mem_cons_self
      have head := run_bucket_bit_cell_work_le
        (entry.1.length - 1) (stateFor entry first) width
        currentCanonical currentBound atLeastTwo
      have tail := ih later
        (fun e member => allWidth e (List.mem_cons_of_mem entry member))
      simp only [layerBucketBitCellWork, degreeSum, Nat.add_mul]
      exact Nat.add_le_add head tail

def checkedBucketBitCellWork (input : SquareFreeSource63.Input) : Nat :=
  layerBucketBitCellWork (PolynomialDdfCheckedLayerBudget63.Layers input)
    (PolynomialDdfCheckedLayerBudget63.traced_good input)

theorem checked_bucket_bit_cell_work_le_degree
    (input : SquareFreeSource63.Input) :
    checkedBucketBitCellWork input ≤
      (denote input.value).natDegree *
        roundBitCellCap ((denote input.value).natDegree + 2) := by
  let entries := PolynomialDdfCheckedLayerBudget63.Layers input
  let degree := (denote input.value).natDegree
  have width : ∀ entry ∈ entries, entry.1.length ≤ degree + 2 := by
    intro entry member
    have bound := member_length_le_weight_add_one entries
      (PolynomialDdfCheckedLayerBudget63.traced_good input) entry member
    rw [PolynomialDdfCheckedLayerBudget63.traced_weight_eq_degree] at bound
    omega
  have first := layer_bucket_bit_cell_work_le_rounds entries
    (PolynomialDdfCheckedLayerBudget63.traced_good input)
    (degree + 2) (by omega) width
  have rounds := degree_sum_le_weight entries
    (PolynomialDdfCheckedLayerBudget63.traced_good input)
  rw [PolynomialDdfCheckedLayerBudget63.traced_weight_eq_degree] at rounds
  exact first.trans (Nat.mul_le_mul_right _ rounds)

def factorWordsBucketBitCellWork (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  checkedBucketBitCellWork
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)

theorem factor_words_bucket_bit_cell_work_le_degree
    (value : List Word) (nonempty : trimWords value ≠ []) :
    factorWordsBucketBitCellWork value nonempty ≤
      (denote value).natDegree *
        roundBitCellCap ((denote value).natDegree + 2) := by
  have bound := checked_bucket_bit_cell_work_le_degree
    (PolynomialEdfPublicFactorWords63.normalizedInput value nonempty)
  rw [PolynomialEdfPublicFactorWords63.normalized_degree_eq value nonempty]
    at bound
  exact bound

def publicDdfBitCellCap (degree : Nat) : Nat :=
  (384 * (degree * degree + degree)) *
      squareBitCellCap (degree + 2) +
    degree * roundBitCellCap (degree + 2)

def publicDdfBitCellWork (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  factorWordsSquareBitCellWork value nonempty +
    factorWordsBucketBitCellWork value nonempty

theorem public_ddf_bit_cell_work_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    publicDdfBitCellWork value nonempty ≤
      publicDdfBitCellCap (denote value).natDegree := by
  unfold publicDdfBitCellWork publicDdfBitCellCap
  exact Nat.add_le_add
    (factor_words_square_bit_cell_work_le_degree value nonempty)
    (factor_words_bucket_bit_cell_work_le_degree value nonempty)

structure PublicDdfWork where
  leaves : List (GF128WordEDF.EDFBucket × Nat)
  bitCellCharge : Nat

def factorWordsWithPublicDdfWork (value : List Word)
    (nonempty : trimWords value ≠ []) : PublicDdfWork :=
  ⟨(factorWordsWithSquareSteps value nonempty).leaves,
    publicDdfBitCellWork value nonempty⟩

theorem factor_words_with_public_ddf_work_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithPublicDdfWork value nonempty).leaves =
      factorWords value nonempty :=
  factor_words_with_square_steps_result value nonempty

theorem factor_words_with_public_ddf_work_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorWordsWithPublicDdfWork value nonempty).bitCellCharge ≤
      publicDdfBitCellCap (denote value).natDegree :=
  public_ddf_bit_cell_work_le value nonempty

end Cryptopals.PolynomialPublicDdfBucketWork63
