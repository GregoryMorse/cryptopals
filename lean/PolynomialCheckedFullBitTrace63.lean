import DdfCachedLoopFullBitTrace63
import PolynomialCheckedBranchBitTrace63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! The complete listed DDF XOR subtotal now follows the same active
source branches as the field-bit and cell costs, through every layer. -/
namespace Cryptopals.PolynomialCheckedFullBitTrace63

open DdfCachedState63
open DdfCachedLoopFullBitTrace63
open PolynomialCheckedBranchBitTrace63
open PolynomialCheckedEdfPipelineTrace63
open PolynomialDdfDegreeBudget63
open PolynomialDdfDirectDivisionXorBudget63
open PolynomialDdfSourceXorBudget63
open PolynomialDdfSquareDivisionXorBudget63
open PolynomialDdfAddXorBudget63
open PolynomialDdfSchoolbookBudget63
open GF128WordEDF PolynomialFactorPipeline63

abbrev Layer := SquareFreeSource63.Entry

theorem full_classified (state : State) :
    ∀ entry ∈ (factorDegreesWithFullBitCells state).1,
      DdfCachedLoop63.Classified entry := by
  simp only [DdfCachedLoopFullBitTrace63.factor_degrees_result]
  exact DdfCachedLoop63.total_classified state

def bucketStageWithFullBitWork (state : State) :
    List EDFBucket × Nat :=
  let ddf := factorDegreesWithFullBitCells state
  let edf := bucketsWithWork ddf.1 (full_classified state)
  (edf.1, ddf.2 + edf.2)

theorem bucket_result (state : State) :
    (bucketStageWithFullBitWork state).1 =
      (bucketStageWithBitWork state).1 := by
  change (bucketsWithWork (factorDegreesWithFullBitCells state).1
      (full_classified state)).1 = _
  rw [buckets_result]
  simp only [DdfCachedLoopFullBitTrace63.factor_degrees_result]
  exact (PolynomialCheckedDdfEdfExecutionTrace63.bucket_stage_result state).symm.trans
    (bucket_stage_bit_result state).symm

theorem bucket_charge (state : State) :
    (bucketStageWithFullBitWork state).2 =
      (bucketStageWithBitWork state).2 +
        listedLoopXorBits state := by
  change (factorDegreesWithFullBitCells state).2 +
      (bucketsWithWork (factorDegreesWithFullBitCells state).1
        (full_classified state)).2 = _
  rw [buckets_charge]
  simp only [DdfCachedLoopFullBitTrace63.factor_degrees_result]
  rw [DdfCachedLoopFullBitTrace63.factor_degrees_charge]
  unfold bucketStageWithBitWork
  dsimp only
  rw [buckets_charge]
  simp only [DdfCachedLoopBitTrace63.factor_degrees_result]
  omega

def layersWithFullBitWork :
    (entries : List Layer) →
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) →
    List (EDFBucket × Nat) × Nat
  | [], _ => ([], 0)
  | entry :: rest, good =>
      let first := good entry List.mem_cons_self
      let current := bucketStageWithFullBitWork (stateFor entry first)
      let later := layersWithFullBitWork rest (fun other member =>
        good other (List.mem_cons_of_mem entry member))
      (current.1.map (fun leaf => (leaf, entry.2)) ++ later.1,
        PolynomialDdfDivisionCellBudget63.initialDivisionCells entry first +
        PolynomialDdfDirectDivisionBitBudget63.initialDivisionBits entry first +
        128 * initialDivisionXors entry first +
        current.2 + later.2)

theorem layers_result (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    (layersWithFullBitWork entries good).1 =
      (layersWithBitWork entries good).1 := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let later : ∀ other ∈ rest, SquareFreeSource63.Good other :=
        fun other member => good other
          (List.mem_cons_of_mem entry member)
      simp only [layersWithFullBitWork, layersWithBitWork]
      rw [bucket_result, ih later]

theorem layers_charge (entries : List Layer)
    (good : ∀ entry ∈ entries, SquareFreeSource63.Good entry) :
    (layersWithFullBitWork entries good).2 =
      (layersWithBitWork entries good).2 +
      128 * (sourceAddWorkSum bucketAddXors entries good +
        sourceWorkSum schoolbookXors entries good +
        sourceSquareDivisionXorSum entries good +
        sourceNonSquareXorSum entries good +
        initialXorSum entries good) := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      let later : ∀ other ∈ rest, SquareFreeSource63.Good other :=
        fun other member => good other
          (List.mem_cons_of_mem entry member)
      simp only [layersWithFullBitWork, layersWithBitWork,
        sourceAddWorkSum, sourceWorkSum,
        sourceSquareDivisionXorSum, sourceNonSquareXorSum,
        initialXorSum]
      rw [bucket_charge, listed_loop_xor_bits_eq, ih later]
      omega

def fullStagesWithAllBits (input : SquareFreeSource63.Input) :
    List (EDFBucket × Nat) × Nat :=
  let squarefree := SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input
  let rest := layersWithFullBitWork squarefree.1.entries
    (PolynomialCheckedFactorStagesTrace63.tracedGood input)
  (rest.1, squarefree.2 + rest.2)

theorem full_result (input : SquareFreeSource63.Input) :
    (fullStagesWithAllBits input).1 = monicRun input := by
  change (layersWithFullBitWork
    (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).1.entries
    (PolynomialCheckedFactorStagesTrace63.tracedGood input)).1 = _
  rw [layers_result]
  exact full_branch_result input

theorem full_charge (input : SquareFreeSource63.Input) :
    (fullStagesWithAllBits input).2 =
      (fullStagesWithBranchBits input).2 +
        totalSourceListedXorBits input := by
  change
    (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).2 +
      (layersWithFullBitWork
        (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).1.entries
        (PolynomialCheckedFactorStagesTrace63.tracedGood input)).2 =
      (fullStagesWithBranchBits input).2 +
        totalSourceListedXorBits input
  have stageEq : (fullStagesWithBranchBits input).2 =
      (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).2 +
      (layersWithBitWork
        (SquareFreeYunExecutionWork63.runWithFullSquareFreeWork input).1.entries
        (PolynomialCheckedFactorStagesTrace63.tracedGood input)).2 := rfl
  rw [stageEq, layers_charge]
  simp only [SquareFreeYunExecutionWork63.full_result]
  unfold totalSourceListedXorBits totalKnownWithSquareXorBits
    totalKnownXorBits totalBucketAddXors totalSchoolbookXors
    totalSquareDivisionXors totalSourceNonSquareXors
    totalInitialDivisionXors
  omega

theorem full_charge_le_terminal_extended
    (value : List GF128Bit.Word)
    (nonempty : GF128WordPolynomial.trimWords value ≠ []) :
    (fullStagesWithAllBits
      (PolynomialNormalization63.normalized value nonempty)).2 ≤
      PolynomialCheckedRouteTerminalWork63.terminalExtendedCharge
        value nonempty := by
  rw [full_charge, full_branch_charge,
    PolynomialCheckedFactorBitTrace63.full_stages_with_ddf_bits_charge,
    PolynomialCheckedDdfEdfExecutionTrace63.full_stages_charge_source]
  unfold PolynomialCheckedRouteTerminalWork63.terminalExtendedCharge
    PolynomialCheckedRouteExtendedWork63.extendedCharge
    PolynomialCheckedRouteComposedWork63.checkedRouteCharge
    PolynomialCheckedCachedDdfAccount63.checkedSourceAndOutputCharge
    PolynomialCheckedCachedDdfAccount63.checkedSourceCells
    PolynomialCheckedCachedDdfAccount63.checkedSourceListedXorBits
  dsimp only
  omega

end Cryptopals.PolynomialCheckedFullBitTrace63