import PolynomialCheckedDdfEdfExecutionTrace63
import PolynomialDdfCheckedBitBudget63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! The cached-DDF bit-work folds traverse the same certified layers as
the source, up to the source's stable multiplicity sort. -/
namespace Cryptopals.PolynomialCheckedDdfBitLayerBridge63

open PolynomialDdfLayerOrderWork63
open PolynomialDdfDegreeBudget63
open PolynomialDdfCheckedLayerBudget63
open PolynomialSquareFreeOrderBridge63
open PolynomialDdfSchoolbookBudget63
open PolynomialDdfDirectDivisionBitBudget63
open PolynomialDdfSquareDivisionBitBudget63
open PolynomialDdfGcdBitBudget63
open PolynomialDdfCheckedBitBudget63
open SquareFreeSource63

abbrev Layer := SquareFreeSource63.Entry

theorem work_sum_eq_generic (cost : List GF128Bit.Word → Nat)
    (entries : List Layer) (good : ∀ entry ∈ entries, Good entry) :
    sourceWorkSum cost entries good =
      sumWithGood (fun entry proof =>
        sourceLoopWork cost (stateFor entry proof)) entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [sourceWorkSum, sumWithGood]
      exact congrArg
        (fun n => sourceLoopWork cost
          (stateFor entry (good entry List.mem_cons_self)) + n)
        (ih _)

theorem direct_initial_eq_generic
    (entries : List Layer) (good : ∀ entry ∈ entries, Good entry) :
    initialDivisionBitSum entries good =
      sumWithGood (fun entry proof =>
        initialDivisionBits entry proof) entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [initialDivisionBitSum, sumWithGood]
      exact congrArg
        (fun n => initialDivisionBits entry
          (good entry List.mem_cons_self) + n)
        (ih _)

theorem direct_loop_eq_generic
    (entries : List Layer) (good : ∀ entry ∈ entries, Good entry) :
    sourceDivisionBitSum entries good =
      sumWithGood (fun entry proof =>
        sourceLoopDivisionBits (stateFor entry proof)) entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [sourceDivisionBitSum, sumWithGood]
      exact congrArg
        (fun n => sourceLoopDivisionBits
          (stateFor entry (good entry List.mem_cons_self)) + n)
        (ih _)

theorem square_loop_eq_generic
    (entries : List Layer) (good : ∀ entry ∈ entries, Good entry) :
    sourceSquareDivisionBitSum entries good =
      sumWithGood (fun entry proof =>
        sourceLoopSquareDivisionBits (stateFor entry proof)) entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [sourceSquareDivisionBitSum, sumWithGood]
      exact congrArg
        (fun n => sourceLoopSquareDivisionBits
          (stateFor entry (good entry List.mem_cons_self)) + n)
        (ih _)

theorem gcd_loop_eq_generic
    (entries : List Layer) (good : ∀ entry ∈ entries, Good entry) :
    sourceGcdBitSum entries good =
      sumWithGood (fun entry proof =>
        sourceLoopGcdBits (stateFor entry proof)) entries good := by
  induction entries with
  | nil => rfl
  | cons entry rest ih =>
      simp only [sourceGcdBitSum, sumWithGood]
      exact congrArg
        (fun n => sourceLoopGcdBits
          (stateFor entry (good entry List.mem_cons_self)) + n)
        (ih _)

theorem schoolbook_source_checked (input : Input) :
    totalSchoolbookBits input = tracedSchoolbookBits input := by
  unfold totalSchoolbookBits tracedSchoolbookBits
  rw [work_sum_eq_generic, work_sum_eq_generic]
  exact sum_with_good_perm _ _ _
    (checked_layers_perm_source input).symm _ _

theorem direct_initial_source_checked (input : Input) :
    initialDivisionBitSum (run input).entries (run_good input) =
      initialDivisionBitSum (Layers input) (traced_good input) := by
  rw [direct_initial_eq_generic, direct_initial_eq_generic]
  exact sum_with_good_perm _ _ _
    (checked_layers_perm_source input).symm _ _

theorem direct_loop_source_checked (input : Input) :
    sourceDivisionBitSum (run input).entries (run_good input) =
      sourceDivisionBitSum (Layers input) (traced_good input) := by
  rw [direct_loop_eq_generic, direct_loop_eq_generic]
  exact sum_with_good_perm _ _ _
    (checked_layers_perm_source input).symm _ _

theorem square_loop_source_checked (input : Input) :
    sourceSquareDivisionBitSum (run input).entries (run_good input) =
      sourceSquareDivisionBitSum (Layers input) (traced_good input) := by
  rw [square_loop_eq_generic, square_loop_eq_generic]
  exact sum_with_good_perm _ _ _
    (checked_layers_perm_source input).symm _ _

theorem gcd_loop_source_checked (input : Input) :
    totalGcdBits input = tracedGcdBits input := by
  unfold totalGcdBits tracedGcdBits
  rw [gcd_loop_eq_generic, gcd_loop_eq_generic]
  exact sum_with_good_perm _ _ _
    (checked_layers_perm_source input).symm _ _

theorem ddf_bits_source_checked (input : Input) :
    totalDdfBits input = tracedDdfBits input := by
  unfold totalDdfBits totalAllDivisionBits totalDirectDivisionBits
    totalSquareDivisionBits tracedDdfBits tracedDirectDivisionBits
    tracedSquareDivisionBits
  rw [schoolbook_source_checked, direct_initial_source_checked,
    direct_loop_source_checked, square_loop_source_checked,
    gcd_loop_source_checked]
  omega

end Cryptopals.PolynomialCheckedDdfBitLayerBridge63