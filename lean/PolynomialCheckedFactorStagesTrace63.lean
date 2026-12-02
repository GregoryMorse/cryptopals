import SquareFreeYunExecutionWork63
import PolynomialCheckedEdfPipelineTrace63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Compose the checked square-free execution trace with every downstream
EDF bucket and layer. This models the source stage boundary, before the
cached-DDF, output-map, final-sort, and certificate work is joined. -/
namespace Cryptopals.PolynomialCheckedFactorStagesTrace63

open GF128WordPolynomial GF128WordDivision GF128WordEDF
open PolynomialFactorPipeline63
open PolynomialCheckedEdfPipelineTrace63

theorem tracedGood (input : SquareFreeSource63.Input) :
    ∀ entry ∈
      (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).1.entries,
      SquareFreeSource63.Good entry := by
  rw [SquareFreeYunExecutionWork63.full_result]
  exact SquareFreeSource63.run_good input

def runWithStages (input : SquareFreeSource63.Input) :
    List (EDFBucket × Nat) × Nat :=
  let squarefree := SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input
  let edf := layersWithWork squarefree.1.entries (tracedGood input)
  (edf.1, squarefree.2 + edf.2)

theorem run_result (input : SquareFreeSource63.Input) :
    (runWithStages input).1 = monicRun input := by
  change
    (layersWithWork
      (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).1.entries
      (tracedGood input)).1 = monicRun input
  rw [layers_result]
  simp only [SquareFreeYunExecutionWork63.full_result, monicRun]

theorem run_charge (input : SquareFreeSource63.Input) :
    (runWithStages input).2 =
      SquareFreeCoveredWork63.coveredSquareFreeCharge input +
      PolynomialCheckedSourceSelectorAggregateBitWork63.checkedSourceSelectorBitCharge input +
      PolynomialCheckedSourceEdfAggregate63.checkedSourceEdfCharge input := by
  change
    (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).2 +
      (layersWithWork
        (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).1.entries
        (tracedGood input)).2 = _
  rw [layers_charge, SquareFreeYunExecutionWork63.full_charge_eq_covered]
  simp only [SquareFreeYunExecutionWork63.full_result,
    PolynomialCheckedSourceSelectorAggregateBitWork63.checkedSourceSelectorBitCharge,
    PolynomialCheckedSourceEdfAggregate63.checkedSourceEdfCharge]
  omega

theorem run_charge_le_degree_four (input : SquareFreeSource63.Input)
    (small : (denote input.value).natDegree ≤ 4) :
    (runWithStages input).2 ≤
      SquareFreeCoveredWork63.coveredSquareFreeCap
        (denote input.value).natDegree +
      2542052761313280 +
      2 * (denote input.value).natDegree *
        PolynomialCheckedSourceEdfAggregate63.localCap
          (denote input.value).natDegree := by
  rw [run_charge]
  have squarefree :=
    SquareFreeCoveredWork63.covered_square_free_charge_le input
  have selector :=
    PolynomialCheckedSourceSelectorAggregateBitWork63.checked_source_selector_bit_charge_le_degree_four
      input small
  have edf :=
    PolynomialCheckedSourceEdfAggregate63.checked_source_edf_charge_le_degree input
  omega

end Cryptopals.PolynomialCheckedFactorStagesTrace63