import PolynomialDdfLayerOrderWork63
import PolynomialCheckedFactorStagesTrace63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Feed the result-preserving cached-DDF factorDegrees trace into the
checked EDF trace on every actual source square-free layer. -/
namespace Cryptopals.PolynomialCheckedDdfEdfExecutionTrace63

open GF128WordPolynomial GF128WordDivision GF128WordEDF
open PolynomialFactorPipeline63 PolynomialDdfDegreeBudget63
open PolynomialCheckedEdfPipelineTrace63
open PolynomialCheckedSourceSelectorAggregateBitWork63
open PolynomialCheckedSourceEdfAggregate63
open PolynomialDdfDivisionCellBudget63
open PolynomialDdfLayerOrderWork63
open DdfCachedLoopTrace63
open PolynomialCheckedRouteTerminalWork63

abbrev Layer := SquareFreeSource63.Entry

theorem tracedClassified (state : DdfCachedState63.State) :
    ∀ entry ∈ (factorDegreesWithJointCells state).1,
      DdfCachedLoop63.Classified entry := by
  simp only [factor_degrees_with_joint_cells_result]
  exact DdfCachedLoop63.total_classified state

def bucketStageWithWork (state : DdfCachedState63.State) :
    List EDFBucket × Nat :=
  let ddf := factorDegreesWithJointCells state
  let edf := bucketsWithWork ddf.1 (tracedClassified state)
  (edf.1, ddf.2 + edf.2)

theorem bucket_stage_result (state : DdfCachedState63.State) :
    (bucketStageWithWork state).1 =
      bucketsRun (DdfCachedLoop63.factorDegrees state)
        (DdfCachedLoop63.total_classified state) := by
  change (bucketsWithWork (factorDegreesWithJointCells state).1
      (tracedClassified state)).1 = _
  rw [buckets_result]
  simp only [factor_degrees_with_joint_cells_result]

theorem bucket_stage_charge (state : DdfCachedState63.State) :
    (bucketStageWithWork state).2 =
      (loopWithJointCells state).2 + terminalOutputCells state +
      ddfSelectorCharges (DdfCachedLoop63.factorDegrees state)
        (DdfCachedLoop63.total_classified state) +
      ddfCharges (DdfCachedLoop63.factorDegrees state)
        (DdfCachedLoop63.total_classified state) := by
  change (factorDegreesWithJointCells state).2 +
      (bucketsWithWork (factorDegreesWithJointCells state).1
        (tracedClassified state)).2 = _
  rw [buckets_charge]
  simp only [factor_degrees_with_joint_cells_result]
  rw [factor_degrees_with_joint_cells_charge,
    loop_with_joint_cells_charge]
  omega

def layersWithWork :
    (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) →
    List (EDFBucket × Nat) × Nat
  | [], _ => ([], 0)
  | entry :: rest, good =>
      let first := good entry List.mem_cons_self
      let current := bucketStageWithWork (stateFor entry first)
      let later := layersWithWork rest (fun other member =>
        good other (List.mem_cons_of_mem entry member))
      (current.1.map (fun leaf => (leaf, entry.2)) ++ later.1,
        initialDivisionCells entry first + current.2 + later.2)

theorem layers_result (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    (layersWithWork entries good).1 =
      PolynomialFactorPipeline63.layersRun entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ other ∈ rest, SquareFreeSource63.Good other :=
        fun other member => good other
          (List.mem_cons_of_mem entry member)
      simp only [layersWithWork, PolynomialFactorPipeline63.layersRun]
      rw [bucket_stage_result, ih later]
      rfl

theorem layers_charge (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    (layersWithWork entries good).2 =
      initialCellSum entries good +
      jointCellSum entries good +
      terminalSum entries good +
      layerSelectorCharges entries good +
      layerCharges entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let first := good entry List.mem_cons_self
      let later : ∀ other ∈ rest, SquareFreeSource63.Good other :=
        fun other member => good other
          (List.mem_cons_of_mem entry member)
      have tail := ih later
      simp only [layersWithWork, initialCellSum, jointCellSum,
        terminalSum, layerSelectorCharges, layerCharges]
      rw [bucket_stage_charge]
      omega

def checkedWithWork (input : SquareFreeSource63.Input) :
    List (EDFBucket × Nat) × Nat :=
  layersWithWork (SquareFreeSource63.run input).entries
    (SquareFreeSource63.run_good input)

theorem checked_result (input : SquareFreeSource63.Input) :
    (checkedWithWork input).1 = monicRun input := by
  exact layers_result _ _

theorem checked_charge (input : SquareFreeSource63.Input) :
    (checkedWithWork input).2 =
      totalInitialDivisionCells input +
      totalJointCells input +
      checkedTerminalCharge input +
      checkedSourceSelectorBitCharge input +
      checkedSourceEdfCharge input := by
  rw [checkedWithWork, layers_charge]
  rw [terminal_source_checked]
  simp only [totalInitialDivisionCells, totalJointCells,
    checkedTerminalCharge, checkedSourceSelectorBitCharge,
    checkedSourceEdfCharge]


def fullStagesWithWork (input : SquareFreeSource63.Input) :
    List (EDFBucket × Nat) × Nat :=
  let squarefree := SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input
  let rest := layersWithWork squarefree.1.entries
    (PolynomialCheckedFactorStagesTrace63.tracedGood input)
  (rest.1, squarefree.2 + rest.2)

theorem full_stages_result (input : SquareFreeSource63.Input) :
    (fullStagesWithWork input).1 = monicRun input := by
  change
    (layersWithWork
      (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).1.entries
      (PolynomialCheckedFactorStagesTrace63.tracedGood input)).1 =
        monicRun input
  rw [layers_result]
  simp only [SquareFreeYunExecutionWork63.full_result, monicRun]

theorem full_stages_charge (input : SquareFreeSource63.Input) :
    (fullStagesWithWork input).2 =
      SquareFreeCoveredWork63.coveredSquareFreeCharge input +
      totalInitialDivisionCells input +
      totalJointCells input +
      checkedTerminalCharge input +
      checkedSourceSelectorBitCharge input +
      checkedSourceEdfCharge input := by
  change
    (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).2 +
      (layersWithWork
        (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).1.entries
        (PolynomialCheckedFactorStagesTrace63.tracedGood input)).2 = _
  rw [layers_charge, SquareFreeYunExecutionWork63.full_charge_eq_covered]
  simp only [SquareFreeYunExecutionWork63.full_result]
  rw [terminal_source_checked]
  simp only [totalInitialDivisionCells, totalJointCells,
    checkedTerminalCharge, checkedSourceSelectorBitCharge,
    checkedSourceEdfCharge]
  omega


theorem full_stages_charge_source (input : SquareFreeSource63.Input) :
    (fullStagesWithWork input).2 =
      SquareFreeCoveredWork63.coveredSquareFreeCharge input +
      PolynomialDdfSourceCallBudget63.totalSourceCells input +
      PolynomialDdfCheckedCellBudget63.checkedControlCells input +
      checkedTerminalCharge input +
      checkedSourceSelectorBitCharge input +
      checkedSourceEdfCharge input := by
  rw [full_stages_charge]
  have joint := total_joint_cells_eq input
  rw [control_source_checked] at joint
  omega
theorem full_stages_charge_le_terminal_extended
    (value : List GF128Bit.Word)
    (nonempty : GF128WordPolynomial.trimWords value ≠ []) :
    (fullStagesWithWork
      (PolynomialNormalization63.normalized value nonempty)).2 ≤
      terminalExtendedCharge value nonempty := by
  rw [full_stages_charge_source]
  unfold terminalExtendedCharge
    PolynomialCheckedRouteExtendedWork63.extendedCharge
    PolynomialCheckedRouteComposedWork63.checkedRouteCharge
    PolynomialCheckedCachedDdfAccount63.checkedSourceAndOutputCharge
    PolynomialCheckedCachedDdfAccount63.checkedSourceCells
  dsimp only
  omega
end Cryptopals.PolynomialCheckedDdfEdfExecutionTrace63