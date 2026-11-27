import PolynomialDdfCheckedLayerBudget63
import PolynomialDdfGcdBitBudget63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialDdfCheckedBitBudget63

open GF128WordPolynomial SquareFreeSource63
open PolynomialDdfCheckedLayerBudget63 PolynomialDdfDegreeBudget63
open PolynomialDdfSchoolbookBudget63
open PolynomialDdfDirectDivisionBitBudget63
open PolynomialDdfSquareDivisionBitBudget63
open PolynomialDdfGcdBitBudget63

private theorem checked_width (input : Input) :
    SquareFreeDegreeBudget63.weight (Layers input) + 1 ≤
      (denote input.value).natDegree + 1 := by
  rw [traced_weight_eq_degree]

def tracedSchoolbookBits (input : Input) : Nat :=
  sourceWorkSum schoolbookBits (Layers input) (traced_good input)

theorem traced_schoolbook_bits_le_degree (input : Input) :
    tracedSchoolbookBits input ≤ (denote input.value).natDegree *
      (8 * (128 * schoolbookBitCap ((denote input.value).natDegree + 1))) := by
  have work := source_work_sum_le_round_sum schoolbookBits
    (Layers input) (traced_good input)
    ((denote input.value).natDegree + 1)
    (schoolbookBitCap ((denote input.value).natDegree + 1))
    (checked_width input)
    (fun value bound => schoolbook_bits_le_cap value _ bound)
  have rounds := traced_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (8 * (128 * schoolbookBitCap ((denote input.value).natDegree + 1)))
    rounds
  simpa only [tracedSchoolbookBits, tracedRounds] using work.trans scaled

def tracedDirectDivisionBits (input : Input) : Nat :=
  initialDivisionBitSum (Layers input) (traced_good input) +
    sourceDivisionBitSum (Layers input) (traced_good input)

theorem traced_direct_division_bits_le_degree (input : Input) :
    tracedDirectDivisionBits input ≤ (denote input.value).natDegree *
      (4 * divisionBitCap ((denote input.value).natDegree + 3)) := by
  have initial := initial_division_bit_sum_le_length
    (Layers input) (traced_good input)
    ((denote input.value).natDegree + 1) (checked_width input)
  have rounds := source_division_bit_sum_le_round_sum
    (Layers input) (traced_good input)
    ((denote input.value).natDegree + 1) (checked_width input)
  have layerCount := SquareFreeDegreeBudget63.length_le_weight
    (Layers input) (traced_good input)
  rw [traced_weight_eq_degree] at layerCount
  have roundCount := traced_rounds_le_degree input
  have initialScaled := Nat.mul_le_mul_right
    (divisionBitCap ((denote input.value).natDegree + 1 + 2)) layerCount
  have roundScaled := Nat.mul_le_mul_right
    (3 * divisionBitCap ((denote input.value).natDegree + 1 + 2)) roundCount
  simp only [Nat.add_assoc, Nat.reduceAdd] at initial initialScaled rounds roundScaled
  unfold tracedDirectDivisionBits
  calc
    _ ≤ (denote input.value).natDegree *
          divisionBitCap ((denote input.value).natDegree + 3) +
        (denote input.value).natDegree *
          (3 * divisionBitCap ((denote input.value).natDegree + 3)) :=
      Nat.add_le_add (initial.trans initialScaled) (rounds.trans roundScaled)
    _ = _ := by ring

def tracedSquareDivisionBits (input : Input) : Nat :=
  sourceSquareDivisionBitSum (Layers input) (traced_good input)

theorem traced_square_division_bits_le_degree (input : Input) :
    tracedSquareDivisionBits input ≤ (denote input.value).natDegree *
      (8 * (128 * squareDivisionBitCap ((denote input.value).natDegree + 1))) := by
  have work := source_square_division_bit_sum_le_round_sum
    (Layers input) (traced_good input)
    ((denote input.value).natDegree + 1) (checked_width input)
  have rounds := traced_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (8 * (128 * squareDivisionBitCap ((denote input.value).natDegree + 1)))
    rounds
  simpa only [tracedSquareDivisionBits, tracedRounds] using work.trans scaled

def tracedGcdBits (input : Input) : Nat :=
  sourceGcdBitSum (Layers input) (traced_good input)

theorem traced_gcd_bits_le_degree (input : Input) :
    tracedGcdBits input ≤ (denote input.value).natDegree *
      (7 * gcdBitCap ((denote input.value).natDegree + 3)) := by
  have work := source_gcd_bit_sum_le_round_sum
    (Layers input) (traced_good input)
    ((denote input.value).natDegree + 1) (checked_width input)
  have rounds := traced_rounds_le_degree input
  have scaled := Nat.mul_le_mul_right
    (7 * gcdBitCap ((denote input.value).natDegree + 1 + 2)) rounds
  simpa only [tracedGcdBits, tracedRounds, Nat.add_assoc, Nat.reduceAdd]
    using work.trans scaled

def tracedDdfBits (input : Input) : Nat :=
  tracedSchoolbookBits input + tracedDirectDivisionBits input +
    tracedSquareDivisionBits input + tracedGcdBits input

theorem traced_ddf_bits_le_degree (input : Input) :
    tracedDdfBits input ≤ (denote input.value).natDegree *
      (8 * (128 * schoolbookBitCap ((denote input.value).natDegree + 1)) +
        4 * divisionBitCap ((denote input.value).natDegree + 3) +
        8 * (128 * squareDivisionBitCap ((denote input.value).natDegree + 1)) +
        7 * gcdBitCap ((denote input.value).natDegree + 3)) := by
  have schoolbook := traced_schoolbook_bits_le_degree input
  have direct := traced_direct_division_bits_le_degree input
  have squares := traced_square_division_bits_le_degree input
  have gcd := traced_gcd_bits_le_degree input
  unfold tracedDdfBits
  calc
    _ ≤ (denote input.value).natDegree *
          (8 * (128 * schoolbookBitCap ((denote input.value).natDegree + 1))) +
        (denote input.value).natDegree *
          (4 * divisionBitCap ((denote input.value).natDegree + 3)) +
        (denote input.value).natDegree *
          (8 * (128 * squareDivisionBitCap ((denote input.value).natDegree + 1))) +
        (denote input.value).natDegree *
          (7 * gcdBitCap ((denote input.value).natDegree + 3)) :=
      Nat.add_le_add (Nat.add_le_add (Nat.add_le_add schoolbook direct) squares) gcd
    _ = _ := by ring

end Cryptopals.PolynomialDdfCheckedBitBudget63
