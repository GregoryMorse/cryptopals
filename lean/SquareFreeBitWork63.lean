import SquareFreeYunDivisionRunWork63
import GF128WordGCDBitWork63
import GF128WordMonicBitWork63

set_option autoImplicit false

namespace Cryptopals.SquareFreeBitWork63

open GF128WordPolynomial GF128WordDivision GF128WordGCD
open GF128WordSquareFree GF128WordTraceLength63
open GF128WordGCDBitWork63 GF128WordDivisionBitWork63
open GF128WordMonicBitWork63
open SquareFreeSource63 SquareFreeGcdPairTrace63
open SquareFreeYunDivisionRunWork63

abbrev Word := GF128Bit.Word

/-- Source Euclidean divisions followed by source monic scaling. -/
def monicGcdWithBitWork (left right : List Word) : MonicBitWork :=
  let gcd := gcdWordsWithDivisionBitWork left right
  let normalized := monicWordsWithBitWork gcd.1
  { normalized with bitCharge := gcd.2 + normalized.bitCharge }

theorem monic_gcd_bit_result (left right : List Word) :
    (monicGcdWithBitWork left right).result = monicGcdWords left right := by
  simp only [monicGcdWithBitWork, monic_bit_result,
    gcd_words_division_bit_result, monicGcdWords]

def monicGcdBitCap (width : Nat) : Nat :=
  width * (width * ((width + 514) * BitCap)) +
    (width + 256) * BitCap

theorem monic_gcd_bit_charge_le (left right : List Word)
    (width : Nat) (leftBound : left.length ≤ width)
    (rightBound : right.length ≤ width) :
    (monicGcdWithBitWork left right).bitCharge ≤
      monicGcdBitCap width := by
  have gcdCharge := gcd_words_division_bit_charge_le left right
  have gcdCap : (gcdWordsWithDivisionBitWork left right).2 ≤
      width * (width * ((width + 514) * BitCap)) :=
    gcdCharge.trans (by
      gcongr <;> exact max_le leftBound rightBound)
  have gcdLength : (gcdWordsWithDivisionBitWork left right).1.length ≤
      width := by
    rw [gcd_words_division_bit_result]
    have prior := GF128WordMonicGCDWork63.gcd_words_result_length_le
      left right
    rw [GF128WordGCDCellWork63.gcd_words_with_cells_result] at prior
    exact prior.trans (max_le leftBound rightBound)
  have monicCharge := monic_bit_charge_le_length
    (gcdWordsWithDivisionBitWork left right).1
  have monicCap : (monicWordsWithBitWork
      (gcdWordsWithDivisionBitWork left right).1).bitCharge ≤
      (width + 256) * BitCap :=
    monicCharge.trans (by gcongr)
  unfold monicGcdWithBitWork monicGcdBitCap
  exact Nat.add_le_add gcdCap monicCap

def totalGcdBitCharge (input : Input) : Nat :=
  ((runPairs input).map fun pair =>
    (monicGcdWithBitWork pair.1 pair.2).bitCharge).sum

theorem total_gcd_bit_charge_le (input : Input) :
    totalGcdBitCharge input ≤
      monicGcdBitCap ((denote input.value).natDegree + 2) *
        (5 * (denote input.value).natDegree + 1) := by
  let width := (denote input.value).natDegree + 2
  have allWidth := run_pairs_width input width le_rfl
  have charged : ∀ pair ∈ runPairs input,
      (monicGcdWithBitWork pair.1 pair.2).bitCharge ≤
        monicGcdBitCap width := by
    intro pair member
    exact monic_gcd_bit_charge_le pair.1 pair.2 width
      (allWidth pair member).1 (allWidth pair member).2
  have calls := SquareFreeGcdCallWork63.run_gcd_calls_le_degree input
  calc
    totalGcdBitCharge input ≤
        monicGcdBitCap width * (runPairs input).length :=
      SquareFreeMonicGCDWork63.sum_charge_le _ _ _ charged
    _ = monicGcdBitCap width *
        SquareFreeGcdCallWork63.runGcdCalls input := by
      rw [run_pairs_length]
    _ ≤ monicGcdBitCap width *
        (5 * (denote input.value).natDegree + 1) :=
      Nat.mul_le_mul_left _ calls

/-- The two executable source divisions at an active Yun state. -/
def yunDivisionBitCharge (state : YunSource63.State) : Nat :=
  let left := state.algebra.remaining
  let right := state.algebra.repeated
  let divisor := sharedWords left right
  let nonempty := sharedWords_trim_nonempty left right
    state.algebra.remainingNonempty
  (divideWordsWithBitWork left divisor nonempty).bitCharge +
    (divideWordsWithBitWork right divisor nonempty).bitCharge

def yunDivisionBitCap (width : Nat) : Nat :=
  2 * width * ((width + 514) * BitCap)

theorem yun_division_bit_charge_le (state : YunSource63.State)
    (width : Nat) (bounded : YunSource63.measure state ≤ width) :
    yunDivisionBitCharge state ≤ yunDivisionBitCap width := by
  have leftBound :=
    (SquareFreeYunGcdCellWork63.remaining_length_le_measure state).trans bounded
  have rightBound :=
    (SquareFreeYunGcdCellWork63.repeated_length_le_measure state).trans bounded
  have divisorBound :
      (sharedWords state.algebra.remaining state.algebra.repeated).length ≤ width :=
    (SquareFreeYunDivisionWork63.shared_words_length_le _ _).trans
      (max_le leftBound rightBound)
  have leftCharge := divide_words_bit_charge_le
    state.algebra.remaining
    (sharedWords state.algebra.remaining state.algebra.repeated)
    (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)
  have rightCharge := divide_words_bit_charge_le
    state.algebra.repeated
    (sharedWords state.algebra.remaining state.algebra.repeated)
    (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)
  have leftCap : (divideWordsWithBitWork state.algebra.remaining
      (sharedWords state.algebra.remaining state.algebra.repeated)
      (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)).bitCharge ≤
      width * ((width + 514) * BitCap) :=
    leftCharge.trans (by gcongr)
  have rightCap : (divideWordsWithBitWork state.algebra.repeated
      (sharedWords state.algebra.remaining state.algebra.repeated)
      (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)).bitCharge ≤
      width * ((width + 514) * BitCap) :=
    rightCharge.trans (by gcongr)
  calc
    yunDivisionBitCharge state =
        (divideWordsWithBitWork state.algebra.remaining
          (sharedWords state.algebra.remaining state.algebra.repeated)
          (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)).bitCharge +
        (divideWordsWithBitWork state.algebra.repeated
          (sharedWords state.algebra.remaining state.algebra.repeated)
          (sharedWords_trim_nonempty _ _ state.algebra.remainingNonempty)).bitCharge := rfl
    _ ≤ width * ((width + 514) * BitCap) +
        width * ((width + 514) * BitCap) :=
      Nat.add_le_add leftCap rightCap
    _ = yunDivisionBitCap width := by unfold yunDivisionBitCap; ring

def totalYunDivisionBitCharge (input : Input) : Nat :=
  ((runStates input).map yunDivisionBitCharge).sum

theorem total_yun_division_bit_charge_le (input : Input) :
    totalYunDivisionBitCharge input ≤
      yunDivisionBitCap ((denote input.value).natDegree + 2) *
        (2 * (denote input.value).natDegree) := by
  let width := (denote input.value).natDegree + 2
  have allWidth := run_states_width input width le_rfl
  have charged : ∀ state ∈ runStates input,
      yunDivisionBitCharge state ≤ yunDivisionBitCap width := by
    intro state member
    exact yun_division_bit_charge_le state width (allWidth state member)
  have rounds := run_round_bound input
  calc
    totalYunDivisionBitCharge input ≤
        yunDivisionBitCap width * (runStates input).length :=
      SquareFreeYunDivisionRunWork63.sum_charge_le _ _ _ charged
    _ = yunDivisionBitCap width * (run input).rounds := by
      rw [run_states_length]
    _ ≤ yunDivisionBitCap width *
        (2 * (denote input.value).natDegree) :=
      Nat.mul_le_mul_left _ rounds

theorem total_square_free_bit_charge_le (input : Input) :
    totalGcdBitCharge input + totalYunDivisionBitCharge input ≤
      monicGcdBitCap ((denote input.value).natDegree + 2) *
        (5 * (denote input.value).natDegree + 1) +
      yunDivisionBitCap ((denote input.value).natDegree + 2) *
        (2 * (denote input.value).natDegree) :=
  Nat.add_le_add (total_gcd_bit_charge_le input)
    (total_yun_division_bit_charge_le input)

end Cryptopals.SquareFreeBitWork63
