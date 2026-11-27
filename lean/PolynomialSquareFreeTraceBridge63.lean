import PolynomialSquareFreeSourceBridge63
import SquareFreeBitWork63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.PolynomialSquareFreeTraceBridge63

open GF128WordPolynomial GF128WordSquareFree
open SquareFreeSource63 SquareFreeGcdPairTrace63
open SquareFreeYunDivisionRunWork63 SquareFreeBitWork63
open PolynomialSquareFreeSourceBridge63

structure TracedRun where
  entries : List Entry
  gcdPairs : List Pair
  divisionStates : List YunSource63.State

/-- One recursive execution emits both the unsorted layer list and the exact
source-shaped GCD/division traces used by the bit-work analysis. -/
def tracedRun (input : Input) : TracedRun :=
  let current := extraction input
  let first := (input.value, derivativeWords input.value)
  let initial := YunSource63.initial input.value input.nonempty input.monic
  if _unit : remaining input = [1] then
    ⟨current.entries, first :: loopPairs initial, loopStates initial⟩
  else
    let deeper := tracedRun (rootInput input)
    ⟨current.entries ++ double deeper.entries,
      first :: (loopPairs initial ++ deeper.gcdPairs),
      loopStates initial ++ deeper.divisionStates⟩
  termination_by input.value.length
  decreasing_by exact root_strict input _unit

theorem traced_run_projections (input : Input) :
    (tracedRun input).entries = unsortedRun input ∧
      (tracedRun input).gcdPairs = runPairs input ∧
      (tracedRun input).divisionStates = runStates input := by
  rw [tracedRun, unsortedRun, runPairs, runStates]
  by_cases unit : remaining input = [1]
  · simp [unit]
  · have deeper := traced_run_projections (rootInput input)
    simp only [unit, dite_false, ite_false]
    exact ⟨by rw [deeper.1], by rw [deeper.2.1], by rw [deeper.2.2]⟩
  termination_by input.value.length
  decreasing_by exact root_strict input unit

theorem checked_eq_traced_entries (input : Input) :
    squareFreeCheckedCertified input.value input.nonempty input.monic =
      some (tracedRun input).entries := by
  rw [(traced_run_projections input).1]
  exact checked_certified_eq_unsorted input

/-- Only the source Euclidean GCD and Yun division bit charges are included. -/
def tracedBitCharge (input : Input) : Nat :=
  (((tracedRun input).gcdPairs.map fun pair =>
    (monicGcdWithBitWork pair.1 pair.2).bitCharge).sum) +
  (((tracedRun input).divisionStates.map yunDivisionBitCharge).sum)

theorem traced_bit_charge_eq_source (input : Input) :
    tracedBitCharge input =
      totalGcdBitCharge input + totalYunDivisionBitCharge input := by
  rw [tracedBitCharge, totalGcdBitCharge, totalYunDivisionBitCharge,
    (traced_run_projections input).2.1,
    (traced_run_projections input).2.2]

theorem traced_bit_charge_le_degree (input : Input) :
    tracedBitCharge input ≤
      monicGcdBitCap ((denote input.value).natDegree + 2) *
        (5 * (denote input.value).natDegree + 1) +
      yunDivisionBitCap ((denote input.value).natDegree + 2) *
        (2 * (denote input.value).natDegree) := by
  rw [traced_bit_charge_eq_source]
  exact total_square_free_bit_charge_le input

end Cryptopals.PolynomialSquareFreeTraceBridge63
