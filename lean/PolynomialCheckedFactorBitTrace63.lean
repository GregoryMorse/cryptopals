import PolynomialCheckedDdfBitLayerBridge63

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Join the actual cached-DDF source's field-bit folds to the already
result-preserving square-free/DDF/EDF stage trace. -/
namespace Cryptopals.PolynomialCheckedFactorBitTrace63

open PolynomialCheckedDdfEdfExecutionTrace63
open PolynomialCheckedDdfBitLayerBridge63
open PolynomialDdfGcdBitBudget63
open PolynomialDdfCheckedBitBudget63
open PolynomialCheckedRouteTerminalWork63

def fullStagesWithDdfBits (input : SquareFreeSource63.Input) :
    List (GF128WordEDF.EDFBucket × Nat) × Nat :=
  let stages := fullStagesWithWork input
  (stages.1, stages.2 + totalDdfBits input)

theorem full_stages_with_ddf_bits_result
    (input : SquareFreeSource63.Input) :
    (fullStagesWithDdfBits input).1 =
      PolynomialFactorPipeline63.monicRun input := by
  exact full_stages_result input

theorem full_stages_with_ddf_bits_charge
    (input : SquareFreeSource63.Input) :
    (fullStagesWithDdfBits input).2 =
      (fullStagesWithWork input).2 + tracedDdfBits input := by
  change (fullStagesWithWork input).2 + totalDdfBits input = _
  rw [ddf_bits_source_checked]

theorem full_stages_with_ddf_bits_le_terminal_extended
    (value : List GF128Bit.Word)
    (nonempty : GF128WordPolynomial.trimWords value ≠ []) :
    (fullStagesWithDdfBits
      (PolynomialNormalization63.normalized value nonempty)).2 ≤
      terminalExtendedCharge value nonempty := by
  rw [full_stages_with_ddf_bits_charge, full_stages_charge_source]
  unfold terminalExtendedCharge
    PolynomialCheckedRouteExtendedWork63.extendedCharge
    PolynomialCheckedRouteComposedWork63.checkedRouteCharge
    PolynomialCheckedCachedDdfAccount63.checkedSourceAndOutputCharge
    PolynomialCheckedCachedDdfAccount63.checkedSourceCells
  dsimp only
  omega

end Cryptopals.PolynomialCheckedFactorBitTrace63