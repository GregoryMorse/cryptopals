import DdfCachedLoopBitTrace63
import PolynomialCheckedEdfPipelineTrace63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Feed the branch-sensitive DDF bit-and-cell trace into the checked EDF
trace over every source square-free layer. -/
namespace Cryptopals.PolynomialCheckedBranchBitTrace63

open DdfCachedState63 DdfCachedLoop63 DdfCachedLoopBitTrace63
open DdfCachedLoopTrace63
open PolynomialDdfDegreeBudget63
open PolynomialDdfDivisionCellBudget63
open PolynomialDdfSchoolbookBudget63
open PolynomialDdfDirectDivisionBitBudget63
open PolynomialDdfSquareDivisionBitBudget63
open PolynomialDdfGcdBitBudget63
open PolynomialCheckedEdfPipelineTrace63
open PolynomialCheckedDdfEdfExecutionTrace63
open PolynomialCheckedFactorBitTrace63
open GF128WordEDF PolynomialFactorPipeline63

abbrev Layer := SquareFreeSource63.Entry

theorem bit_classified (state : State) :
    ∀ entry ∈ (factorDegreesWithBitCells state).1,
      DdfCachedLoop63.Classified entry := by
  simp only [factor_degrees_result]
  exact DdfCachedLoop63.total_classified state

def bucketStageWithBitWork (state : State) :
    List EDFBucket × Nat :=
  let ddf := factorDegreesWithBitCells state
  let edf := bucketsWithWork ddf.1 (bit_classified state)
  (edf.1, ddf.2 + edf.2)

theorem bucket_stage_bit_result (state : State) :
    (bucketStageWithBitWork state).1 =
      (bucketStageWithWork state).1 := by
  change (bucketsWithWork (factorDegreesWithBitCells state).1
      (bit_classified state)).1 = _
  rw [buckets_result]
  simp only [factor_degrees_result]
  exact (bucket_stage_result state).symm

theorem bucket_stage_bit_charge (state : State) :
    (bucketStageWithBitWork state).2 =
      (bucketStageWithWork state).2 +
      sourceLoopWork schoolbookBits state +
      sourceLoopDivisionBits state +
      sourceLoopSquareDivisionBits state +
      sourceLoopGcdBits state := by
  change (factorDegreesWithBitCells state).2 +
      (bucketsWithWork (factorDegreesWithBitCells state).1
        (bit_classified state)).2 = _
  rw [buckets_charge]
  simp only [factor_degrees_result]
  rw [factor_degrees_charge, bucket_stage_charge,
    loop_with_joint_cells_charge]
  omega

def layersWithBitWork :
    (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) →
    List (EDFBucket × Nat) × Nat
  | [], _ => ([], 0)
  | entry :: rest, good =>
      let first := good entry List.mem_cons_self
      let current := bucketStageWithBitWork (stateFor entry first)
      let later := layersWithBitWork rest (fun other member =>
        good other (List.mem_cons_of_mem entry member))
      (current.1.map (fun leaf => (leaf, entry.2)) ++ later.1,
        initialDivisionCells entry first +
        initialDivisionBits entry first + current.2 + later.2)

theorem layers_bit_result (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    (layersWithBitWork entries good).1 =
      (PolynomialCheckedDdfEdfExecutionTrace63.layersWithWork entries good).1 := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let later : ∀ other ∈ rest, SquareFreeSource63.Good other :=
        fun other member => good other
          (List.mem_cons_of_mem entry member)
      simp only [layersWithBitWork, PolynomialCheckedDdfEdfExecutionTrace63.layersWithWork]
      rw [bucket_stage_bit_result, ih later]

theorem layers_bit_charge (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    (layersWithBitWork entries good).2 =
      (PolynomialCheckedDdfEdfExecutionTrace63.layersWithWork entries good).2 +
      sourceWorkSum schoolbookBits entries good +
      initialDivisionBitSum entries good +
      sourceDivisionBitSum entries good +
      sourceSquareDivisionBitSum entries good +
      sourceGcdBitSum entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let later : ∀ other ∈ rest, SquareFreeSource63.Good other :=
        fun other member => good other
          (List.mem_cons_of_mem entry member)
      simp only [layersWithBitWork, PolynomialCheckedDdfEdfExecutionTrace63.layersWithWork, sourceWorkSum,
        initialDivisionBitSum, sourceDivisionBitSum,
        sourceSquareDivisionBitSum, sourceGcdBitSum]
      rw [bucket_stage_bit_charge, ih later]
      omega

def fullStagesWithBranchBits (input : SquareFreeSource63.Input) :
    List (EDFBucket × Nat) × Nat :=
  let squarefree := SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input
  let rest := layersWithBitWork squarefree.1.entries
    (PolynomialCheckedFactorStagesTrace63.tracedGood input)
  (rest.1, squarefree.2 + rest.2)

theorem full_branch_result (input : SquareFreeSource63.Input) :
    (fullStagesWithBranchBits input).1 =
      monicRun input := by
  change (layersWithBitWork
    (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).1.entries
    (PolynomialCheckedFactorStagesTrace63.tracedGood input)).1 = _
  rw [layers_bit_result]
  exact full_stages_result input

theorem full_branch_charge (input : SquareFreeSource63.Input) :
    (fullStagesWithBranchBits input).2 =
      (fullStagesWithDdfBits input).2 := by
  change
    (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).2 +
      (layersWithBitWork
        (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).1.entries
        (PolynomialCheckedFactorStagesTrace63.tracedGood input)).2 =
      (fullStagesWithWork input).2 + totalDdfBits input
  have stageEq : (fullStagesWithWork input).2 =
      (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).2 +
      (PolynomialCheckedDdfEdfExecutionTrace63.layersWithWork
        (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).1.entries
        (PolynomialCheckedFactorStagesTrace63.tracedGood input)).2 := rfl
  rw [stageEq, layers_bit_charge]
  simp only [SquareFreeYunExecutionWork63.full_result]
  unfold totalDdfBits totalSchoolbookBits totalAllDivisionBits
    totalDirectDivisionBits totalSquareDivisionBits totalGcdBits
  omega

theorem full_branch_le_terminal_extended
    (value : List GF128Bit.Word)
    (nonempty : GF128WordPolynomial.trimWords value ≠ []) :
    (fullStagesWithBranchBits
      (PolynomialNormalization63.normalized value nonempty)).2 ≤
      PolynomialCheckedRouteTerminalWork63.terminalExtendedCharge
        value nonempty := by
  rw [full_branch_charge]
  exact full_stages_with_ddf_bits_le_terminal_extended value nonempty

end Cryptopals.PolynomialCheckedBranchBitTrace63