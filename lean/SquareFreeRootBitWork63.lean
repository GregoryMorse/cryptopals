import SquareFreePrimitiveRunWork63
import GF128BitWork63

set_option autoImplicit false

namespace Cryptopals.SquareFreeRootBitWork63

open GF128WordPolynomial GF128WordSquareFree GF128BitWork63
open SquareFreeSource63 SquareFreePrimitiveRunWork63
open PolynomialEvenCoefficients63

abbrev Word := GF128Bit.Word
abbrev BitCap := 770 * 128

/-- Count the executable field multiplication at every square-iteration step. -/
def squareIterWithBitWork : Nat → Word → Word × Nat
  | 0, value => (value, 0)
  | steps + 1, value =>
      let product := multiplyWithWork value value
      let later := squareIterWithBitWork steps product.result
      (later.1, bitUnits product + later.2)

theorem square_iter_bit_result (steps : Nat) (value : Word) :
    (squareIterWithBitWork steps value).1 =
      GF128Bit.squareIter steps value := by
  induction steps generalizing value with
  | zero => rfl
  | succ steps ih =>
      simp only [squareIterWithBitWork, GF128Bit.squareIter,
        multiply_work_result]
      exact ih _

theorem square_iter_bit_charge_le (steps : Nat) (value : Word) :
    (squareIterWithBitWork steps value).2 ≤ steps * BitCap := by
  induction steps generalizing value with
  | zero => rfl
  | succ steps ih =>
      have head := multiply_work_bit_units_le value value
      have tail := ih (multiplyWithWork value value).result
      change bitUnits (multiplyWithWork value value) +
        (squareIterWithBitWork steps
          (multiplyWithWork value value).result).2 ≤
            (steps + 1) * BitCap
      rw [Nat.add_mul, Nat.one_mul]
      norm_num [BitCap] at head tail ⊢
      omega

/-- Same parity recursion as `squareRootWords`, with one counted 127-step
    square iterator for every retained even-position coefficient. -/
def squareRootWithBitWork : List Word → List Word × Nat
  | [] => ([], 0)
  | [even] =>
      let rooted := squareIterWithBitWork 127 even
      ([rooted.1], rooted.2)
  | even :: _ :: rest =>
      let rooted := squareIterWithBitWork 127 even
      let later := squareRootWithBitWork rest
      (rooted.1 :: later.1, rooted.2 + later.2)

theorem square_root_bit_result (value : List Word) :
    (squareRootWithBitWork value).1 = squareRootWords value := by
  match value with
  | [] => rfl
  | [_] => simp [squareRootWithBitWork, squareRootWords,
      square_iter_bit_result]
  | _ :: _ :: rest =>
      simp only [squareRootWithBitWork, squareRootWords,
        square_iter_bit_result]
      rw [square_root_bit_result rest]
termination_by value.length

theorem square_root_bit_charge_le (value : List Word) :
    (squareRootWithBitWork value).2 ≤
      ((value.length + 1) / 2) * (127 * BitCap) := by
  match value with
  | [] => decide
  | [even] =>
      simpa [squareRootWithBitWork] using
        square_iter_bit_charge_le 127 even
  | even :: odd :: rest =>
      have head := square_iter_bit_charge_le 127 even
      have tail := square_root_bit_charge_le rest
      simp only [squareRootWithBitWork, List.length_cons] at *
      have ceil : (rest.length + 1 + 1 + 1) / 2 =
          (rest.length + 1) / 2 + 1 := by omega
      rw [ceil, Nat.add_mul]
      omega
termination_by value.length

def squareRootTrimWithBitWork (value : List Word) : List Word × Nat :=
  let rooted := squareRootWithBitWork value
  (trimWords rooted.1, rooted.2)

theorem square_root_trim_bit_result (value : List Word) :
    (squareRootTrimWithBitWork value).1 =
      trimWords (squareRootWords value) := by
  simp only [squareRootTrimWithBitWork, square_root_bit_result]

theorem root_input_bit_result (input : Input) :
    (squareRootTrimWithBitWork (remaining input)).1 =
      (rootInput input).value := by
  rw [square_root_trim_bit_result]
  exact (indexed_root_exact (remaining input)).symm

theorem local_root_bit_charge_le (input : Input) :
    (squareRootTrimWithBitWork (remaining input)).2 ≤
      ((denote input.value).natDegree + 1) * (127 * BitCap) := by
  have rootCharge := square_root_bit_charge_le (remaining input)
  have width := input_length_eq_degree input
  have remainingWidth := remaining_length_le_input input
  have ceilBound : ((remaining input).length + 1) / 2 ≤
      input.value.length := by omega
  change (squareRootWithBitWork (remaining input)).2 ≤ _
  rw [← width]
  exact rootCharge.trans (Nat.mul_le_mul_right _ ceilBound)

/-- Only nonterminal source layers take a coefficient-wise square root. -/
def rootRunBitCharge (input : Input) : Nat :=
  if remaining input = [1] then 0
  else (squareRootTrimWithBitWork (remaining input)).2 +
    rootRunBitCharge (rootInput input)
  termination_by input.value.length
  decreasing_by exact root_strict input (by assumption)

theorem root_run_bit_charge_le (input : Input) :
    rootRunBitCharge input ≤
      4 * (127 * BitCap) * ((denote input.value).natDegree + 1) := by
  rw [rootRunBitCharge]
  split_ifs with unit
  · omega
  · have localBound := local_root_bit_charge_le input
    have next := root_run_bit_charge_le (rootInput input)
    have half := root_degree_bound input
    have strict := root_degree_strict input unit
    norm_num [BitCap] at localBound next ⊢
    omega
termination_by input.value.length
decreasing_by exact root_strict input (by assumption)

end Cryptopals.SquareFreeRootBitWork63
