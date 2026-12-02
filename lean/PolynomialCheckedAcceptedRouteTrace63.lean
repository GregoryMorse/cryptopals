import PolynomialCheckedFullBitTrace63
import PolynomialCheckedRouteCertificateTraceJoin63
import PolynomialCheckedPipelineOutputTrace63
import PolynomialFinalSortWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Feed the costed square-free/DDF/EDF result into the actual output
entry map, stable final sort and accepted manual certificate trace. -/
namespace Cryptopals.PolynomialCheckedAcceptedRouteTrace63

open GF128WordPolynomial
open PolynomialNormalization63
open PolynomialFinalSortWork63
open PolynomialCheckedFullBitTrace63
open PolynomialCertificateTraceWork63
open PolynomialCheckedPipelineOutputWork63
open PolynomialPublicFactorSortedWork63
open PolynomialManualLexWork63

abbrev Word := GF128Bit.Word
abbrev Result := PolynomialNormalization63.Result

def sortedResultWithWork (value : List Word)
    (nonempty : trimWords value ≠ []) : Result × Nat :=
  let input := normalized value nonempty
  let stages := fullStagesWithAllBits input
  let entries := asEntries stages.1
  let sorted := sortWithWork entries
  let result : Result := ⟨(trimWords value).getLast nonempty,
    sorted.entries⟩
  (result,
    (GF128WordMonicBitWork63.monicWordsWithBitWork value).bitCharge +
    stages.2 + 3 * stages.1.length +
    sorted.comparisons + sorted.consCells +
    sortScan entries + sortBuildWork entries)

theorem sorted_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (sortedResultWithWork value nonempty).1 =
      PolynomialFinalSort63.factorNonzero value nonempty := by
  unfold sortedResultWithWork
  dsimp only
  rw [full_result, sort_with_work_result]
  simp only [PolynomialFinalSort63.factorNonzero,
    PolynomialNormalization63.factorNonzero,
    PolynomialNormalization63.factors]

theorem sorted_charge (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (sortedResultWithWork value nonempty).2 =
      (GF128WordMonicBitWork63.monicWordsWithBitWork value).bitCharge +
      (fullStagesWithAllBits (normalized value nonempty)).2 +
      checkedPipelineOutputCells (normalized value nonempty) +
      finalSortCharge value nonempty := by
  unfold sortedResultWithWork
  dsimp only
  rw [full_result, checked_pipeline_output_cells_eq]
  unfold finalSortCharge factorSortWork factors
  omega

def acceptedRouteWithWork (value : List Word)
    (nonempty : trimWords value ≠ []) :
    Option Result × Nat :=
  let sorted := sortedResultWithWork value nonempty
  let checked := certificateTrace value sorted.1
  (if checked.1 then some sorted.1 else none,
    sorted.2 + checked.2)

theorem accepted_route_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (acceptedRouteWithWork value nonempty).1 =
      PolynomialPostcondition63.factor value := by
  change (if (certificateTrace value
      (sortedResultWithWork value nonempty).1).1 then
      some (sortedResultWithWork value nonempty).1 else none) = _
  rw [sorted_result]
  have accepted :
      (certificateTrace value
        (PolynomialFinalSort63.factorNonzero value nonempty)).1 = true := by
    rw [certificate_trace_result,
      PolynomialCertificateOuterWork63.certificate_manual_outer_eq,
      PolynomialCertificateEqualityWork63.certificate_manual_eq_eq,
      PolynomialCertificateNoDivision63.certificate_no_div_eq]
    exact PolynomialPostcondition63.computed_certificate value nonempty
  rw [accepted, PolynomialPostcondition63.factor_accepts value nonempty]
  simp

theorem accepted_route_charge (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (acceptedRouteWithWork value nonempty).2 =
      (GF128WordMonicBitWork63.monicWordsWithBitWork value).bitCharge +
      (fullStagesWithAllBits (normalized value nonempty)).2 +
      checkedPipelineOutputCells (normalized value nonempty) +
      finalSortCharge value nonempty +
      (certificateTrace value
        (PolynomialFinalSort63.factorNonzero value nonempty)).2 := by
  unfold acceptedRouteWithWork
  dsimp only
  rw [sorted_result, sorted_charge]

theorem accepted_route_charge_le_terminal
    (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (acceptedRouteWithWork value nonempty).2 ≤
      PolynomialCheckedRouteTerminalWork63.terminalExtendedCharge
        value nonempty + 1 := by
  rw [accepted_route_charge, full_charge,
    PolynomialCheckedBranchBitTrace63.full_branch_charge,
    PolynomialCheckedFactorBitTrace63.full_stages_with_ddf_bits_charge,
    PolynomialCheckedDdfEdfExecutionTrace63.full_stages_charge_source]
  have budget :=
    PolynomialCertificateBudgetBridge63.accepted_result_budget_check
      value nonempty
  have trace := PolynomialCertificateEntryNormalizeWork63.accepted_budget_check_trace
    (PolynomialFinalSort63.factorNonzero value nonempty).entries
    (denote value).natDegree budget
  rw [accepted_certificate_trace_charge]
  rw [PolynomialPostcondition63.input_degree value nonempty]
  rw [trace]
  unfold PolynomialCheckedRouteTerminalWork63.terminalExtendedCharge
    PolynomialCheckedRouteExtendedWork63.extendedCharge
    PolynomialCheckedRouteComposedWork63.checkedRouteCharge
    PolynomialCheckedCachedDdfAccount63.checkedSourceAndOutputCharge
    PolynomialCheckedCachedDdfAccount63.checkedSourceCells
    PolynomialCheckedCachedDdfAccount63.checkedSourceListedXorBits
  dsimp only
  omega

theorem chosen_accepted_route_trace
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : Word)
    (aadBytes ciphertextBytes : Nat) (different : left₁ ≠ right₁) :
    let coefficients := GCMNonceReuse.authenticationPolynomialWords
      (GCM63FramedPolynomial.pythonFramed [aad]
        [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (GCM63FramedPolynomial.csharpFramed [aad]
        [right₁, right₂, right₃] aadBytes ciphertextBytes) tag
    ∃ (nonempty : trimWords coefficients ≠ []),
      (acceptedRouteWithWork coefficients nonempty).1 =
        some (PolynomialFinalSort63.factorNonzero coefficients nonempty) ∧
      (acceptedRouteWithWork coefficients nonempty).2 ≤
        2544555801307805 := by
  dsimp only
  obtain ⟨nonempty, _, cap⟩ :=
    PolynomialCheckedRouteTerminalWork63.chosen_checked_route_terminal
      aad left₁ left₂ left₃ right₁ right₂ right₃ tag
      aadBytes ciphertextBytes different
  refine ⟨nonempty, ?_, ?_⟩
  · rw [accepted_route_result,
      PolynomialPostcondition63.factor_accepts _ nonempty]
  · have work := accepted_route_charge_le_terminal _ nonempty
    rw [PolynomialCheckedRouteTerminalWork63.terminal_extended_cap_six_four_value] at cap
    omega
end Cryptopals.PolynomialCheckedAcceptedRouteTrace63