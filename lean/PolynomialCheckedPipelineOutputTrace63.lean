import PolynomialCheckedRouteExtendedWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! Execute the checked layer mapper and append, retaining a branch-sensitive
cell count. This covers the layer output map and final entry map only; the
square-free, DDF and EDF computations have separate charges. -/
namespace Cryptopals.PolynomialCheckedPipelineOutputTrace63

open GF128WordPolynomial GF128WordEDF GF128WordFullFactorization PolynomialFactorPipeline63
open PolynomialNormalization63 PolynomialCheckedPipelineOutputWork63

abbrev Word := GF128Bit.Word
abbrev Layer := SquareFreeSource63.Entry

def layersRunWithOutputCells :
    (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) →
      List (EDFBucket × Nat) × Nat
  | [], _ => ([], 0)
  | entry :: rest, good =>
      let currentGood := good entry List.mem_cons_self
      let leaves := squarefreeRun (layerInput entry currentGood)
        currentGood.2.2.1
      let head := leaves.map (fun leaf => (leaf, entry.2))
      let tail := layersRunWithOutputCells rest
        (fun later member => good later (List.mem_cons_of_mem entry member))
      (head ++ tail.1, 2 * leaves.length + tail.2)

theorem layers_run_with_output_cells_result (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    (layersRunWithOutputCells entries good).1 = layersRun entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
    simp only [layersRunWithOutputCells, layersRun]
    rw [ih]

theorem layers_run_with_output_cells_charge (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    (layersRunWithOutputCells entries good).2 =
      layerMapAppendCells entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
    simp only [layersRunWithOutputCells, layerMapAppendCells]
    rw [ih]

def monicRunWithOutputCells (input : SquareFreeSource63.Input) :
    List (EDFBucket × Nat) × Nat :=
  layersRunWithOutputCells (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem monic_run_with_output_cells_result
    (input : SquareFreeSource63.Input) :
    (monicRunWithOutputCells input).1 = monicRun input := by
  exact layers_run_with_output_cells_result _ _

theorem monic_run_with_output_cells_charge
    (input : SquareFreeSource63.Input) :
    (monicRunWithOutputCells input).2 =
      layerMapAppendCells (SquareFreeSource63.run input).entries
        (SquareFreeSource63.run_good input) := by
  exact layers_run_with_output_cells_charge _ _

def factorEntriesExecutedWithOutputCells (value : List Word)
    (nonempty : trimWords value ≠ []) :
    List PolynomialNormalization63.Entry × Nat :=
  let run := monicRunWithOutputCells (normalized value nonempty)
  (asEntries run.1, run.2 + run.1.length)

theorem factor_entries_executed_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorEntriesExecutedWithOutputCells value nonempty).1 =
      factors value nonempty := by
  unfold factorEntriesExecutedWithOutputCells factors
  dsimp only
  rw [monic_run_with_output_cells_result]

theorem factor_entries_executed_charge (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorEntriesExecutedWithOutputCells value nonempty).2 =
      checkedPipelineOutputCells (normalized value nonempty) := by
  unfold factorEntriesExecutedWithOutputCells checkedPipelineOutputCells
  dsimp only
  rw [monic_run_with_output_cells_result,
    monic_run_with_output_cells_charge]

theorem factor_entries_executed_le_degree (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorEntriesExecutedWithOutputCells value nonempty).2 ≤
      3 * (denote value).natDegree := by
  rw [factor_entries_executed_charge]
  exact factor_entries_with_output_cells_le_degree value nonempty

theorem executed_output_charge_within_checked_route (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorEntriesExecutedWithOutputCells value nonempty).2 ≤
      PolynomialCheckedCachedDdfAccount63.checkedSourceAndOutputCharge
        value nonempty := by
  rw [factor_entries_executed_charge]
  unfold PolynomialCheckedCachedDdfAccount63.checkedSourceAndOutputCharge
  omega

theorem executed_output_charge_within_extended (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorEntriesExecutedWithOutputCells value nonempty).2 ≤
      PolynomialCheckedRouteExtendedWork63.extendedCharge value nonempty := by
  have within := executed_output_charge_within_checked_route value nonempty
  unfold PolynomialCheckedRouteExtendedWork63.extendedCharge
    PolynomialCheckedRouteComposedWork63.checkedRouteCharge
  dsimp only
  omega

end Cryptopals.PolynomialCheckedPipelineOutputTrace63