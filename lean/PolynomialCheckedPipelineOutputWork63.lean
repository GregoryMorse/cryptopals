import PolynomialCheckedRouteAudit63

set_option autoImplicit false
set_option Elab.async false

/-! Count the map/append cells in the actual checked factor pipeline's
square-free layer aggregator and the final `asEntries` map. -/
namespace Cryptopals.PolynomialCheckedPipelineOutputWork63

open GF128WordPolynomial GF128WordDivision
open PolynomialFactorPipeline63 PolynomialNormalization63

abbrev Word := GF128Bit.Word
abbrev Layer := SquareFreeSource63.Entry

def layerMapAppendCells :
    (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) → Nat
  | [], _ => 0
  | entry :: rest, good =>
      let currentGood := good entry List.mem_cons_self
      2 * (squarefreeRun (layerInput entry currentGood)
          currentGood.2.2.1).length +
        layerMapAppendCells rest (fun later member =>
          good later (List.mem_cons_of_mem entry member))

theorem layer_map_append_cells_eq (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    layerMapAppendCells entries good = 2 * (layersRun entries good).length := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let later : ∀ e ∈ rest, SquareFreeSource63.Good e :=
        fun e member => good e (List.mem_cons_of_mem entry member)
      have tail := ih later
      simp only [layerMapAppendCells, layersRun,
        List.length_append, List.length_map]
      omega

def checkedPipelineOutputCells (input : SquareFreeSource63.Input) : Nat :=
  layerMapAppendCells (SquareFreeSource63.run input).entries
      (SquareFreeSource63.run_good input) +
    (monicRun input).length

theorem checked_pipeline_output_cells_eq (input : SquareFreeSource63.Input) :
    checkedPipelineOutputCells input = 3 * (monicRun input).length := by
  rw [checkedPipelineOutputCells, layer_map_append_cells_eq]
  unfold monicRun
  omega

def factorEntriesWithOutputCells (value : List Word)
    (nonempty : trimWords value ≠ []) :
    List PolynomialNormalization63.Entry × Nat :=
  let input := normalized value nonempty
  (factors value nonempty, checkedPipelineOutputCells input)

theorem factor_entries_with_output_cells_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorEntriesWithOutputCells value nonempty).1 =
      factors value nonempty := rfl

theorem factor_entries_with_output_cells_le_degree (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (factorEntriesWithOutputCells value nonempty).2 ≤
      3 * (denote value).natDegree := by
  have bound := factors_length_bound value nonempty
  have same : (factors value nonempty).length =
      (monicRun (normalized value nonempty)).length := by
    simp only [factors, asEntries, List.length_map]
  rw [same] at bound
  change checkedPipelineOutputCells (normalized value nonempty) ≤ _
  rw [checked_pipeline_output_cells_eq]
  exact Nat.mul_le_mul_left 3 bound

end Cryptopals.PolynomialCheckedPipelineOutputWork63
