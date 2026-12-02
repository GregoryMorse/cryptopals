import PolynomialCheckedAcceptedRouteTrace63
import PolynomialWordRootReadoutWork63
import PolynomialPublicFactorHostWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Feed the accepted checked factorization result through the source-shaped
linear-root readout and host block conversion, charging both traversals. -/
namespace Cryptopals.PolynomialCheckedHostReadoutTrace63

open GF128WordPolynomial
open PolynomialCheckedAcceptedRouteTrace63
open PolynomialWordRootReadoutWork63
open PolynomialWordRootReadout63
open PolynomialPublicFactorHostWork63
open PolynomialCertificateTraceWork63
open PolynomialNormalization63

abbrev Word := GF128Bit.Word

def hostBlocksWithWork (value : List Word)
    (nonempty : trimWords value ≠ []) : Option (List Word) × Nat :=
  let accepted := acceptedRouteWithWork value nonempty
  match accepted.1 with
  | none => (none, accepted.2)
  | some result =>
      let roots := rootsWithWork result.entries
      let encoded := GF128HostConversionWork63.reverseWordsWithSteps
        (roots.1.map Prod.fst)
      (some encoded.1, accepted.2 + roots.2 + encoded.2)

theorem host_blocks_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (hostBlocksWithWork value nonempty).1 =
      computedHostBlocks value := by
  unfold hostBlocksWithWork
  dsimp only
  rw [accepted_route_result,
    PolynomialPostcondition63.factor_accepts value nonempty]
  dsimp only
  rw [accepted_roots_with_work_result]
  exact (computed_host_blocks_nonzero value nonempty).symm

theorem host_blocks_charge (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (hostBlocksWithWork value nonempty).2 =
      (acceptedRouteWithWork value nonempty).2 +
      acceptedRootWork value nonempty +
      acceptedHostSteps value nonempty := by
  unfold hostBlocksWithWork
  dsimp only
  rw [accepted_route_result,
    PolynomialPostcondition63.factor_accepts value nonempty]
  dsimp only
  rw [accepted_roots_with_work_result]
  rfl

theorem host_blocks_charge_le_terminal (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (hostBlocksWithWork value nonempty).2 ≤
      PolynomialCheckedRouteTerminalWork63.terminalExtendedCharge
        value nonempty + 1 := by
  rw [host_blocks_charge, accepted_route_charge,
    PolynomialCheckedFullBitTrace63.full_charge,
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

end Cryptopals.PolynomialCheckedHostReadoutTrace63