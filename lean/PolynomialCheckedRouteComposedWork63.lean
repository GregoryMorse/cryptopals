import GCM63ChosenSourceSelectorBitWork
import SquareFreeCoveredWork63
import PolynomialDdfCheckedBitBudget63
import PolynomialFactorCachedDdfCovered63
import PolynomialCertificateOuterWork63
import GF128WordMonicBitWork63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! Compose the checked factorization route's existing source-shaped
arithmetic, list and terminal certificates. This is an accounted charge:
source-operation coverage must be audited separately before calling it a
complete machine-independent bit-work bound. -/
namespace Cryptopals.PolynomialCheckedRouteComposedWork63

open GF128WordPolynomial GF128WordDivision
open PolynomialNormalization63
open PolynomialCheckedCachedDdfAccount63
open PolynomialCheckedSourceEdfAggregate63
open PolynomialCheckedSourceSelectorAggregateBitWork63
open PolynomialPublicFactorSortedWork63
open PolynomialPublicFactorHostWork63
open PolynomialWordRootReadoutWork63
open PolynomialPublicCertificateAccount63
open PolynomialCertificateNoDivision63
open PolynomialCertificateEqualityWork63
open PolynomialCertificateOuterWork63

abbrev Word := GF128Bit.Word

noncomputable def checkedRouteCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  let input := normalized value nonempty
  (GF128WordMonicBitWork63.monicWordsWithBitWork value).bitCharge +
  SquareFreeCoveredWork63.coveredSquareFreeCharge input +
  PolynomialDdfCheckedBitBudget63.tracedDdfBits input +
  checkedSourceAndOutputCharge value nonempty +
  checkedSourceSelectorBitCharge input +
  checkedSourceEdfCharge input +
  finalSortCharge value nonempty +
  acceptedHostSteps value nonempty +
  acceptedRootWork value nonempty +
  acceptedPostconditionCharge value nonempty +
  acceptedManualBudgetArithmeticWork value nonempty +
  acceptedEqualityWork value nonempty +
  outerCertificateCharge value

def checkedRouteCap (length degree : Nat) : Nat :=
  (length + 256) * GF128WordDivisionBitWork63.BitCap +
  SquareFreeCoveredWork63.coveredSquareFreeCap degree +
  PolynomialFactorCachedDdfCovered63.cachedDdfBitCap degree +
  checkedSourceAndOutputCap degree +
  2542052761313280 +
  2 * degree * localCap degree +
  finalSortCap degree +
  144 * degree +
  degree * (degree + 4) +
  postconditionCap degree +
  (degree + 2 * degree) * (degree + 1) +
  (130 * (degree + 1) + 1) +
  (131 * length + 130)

theorem checked_route_charge_le (value : List Word)
    (nonempty : trimWords value ≠ [])
    (degreeBound : (denote value).natDegree ≤ 4) :
    checkedRouteCharge value nonempty ≤
      checkedRouteCap value.length (denote value).natDegree := by
  let input := normalized value nonempty
  have normalizedDegree : (denote input.value).natDegree =
      (denote value).natDegree := normalized_degree value nonempty
  have monic := GF128WordMonicBitWork63.monic_bit_charge_le_length value
  have squarefree := SquareFreeCoveredWork63.covered_square_free_charge_le input
  rw [normalizedDegree] at squarefree
  have ddf := PolynomialDdfCheckedBitBudget63.traced_ddf_bits_le_degree input
  rw [normalizedDegree] at ddf
  have ddfCap : PolynomialDdfCheckedBitBudget63.tracedDdfBits input ≤
      PolynomialFactorCachedDdfCovered63.cachedDdfBitCap
        (denote value).natDegree := by
    simpa only [PolynomialFactorCachedDdfCovered63.cachedDdfBitCap]
      using ddf
  have source := checked_source_and_output_charge_le value nonempty
  have selector := checked_source_selector_bit_charge_le_degree_four input
    (by rw [normalizedDegree]; exact degreeBound)
  have edf := checked_source_edf_charge_le_degree input
  rw [normalizedDegree] at edf
  have sort := final_sort_charge_le value nonempty
  have host := accepted_host_steps_le value nonempty
  have roots := accepted_root_work_le_degree value nonempty
  have certificate := accepted_postcondition_charge_le value nonempty
  have arithmetic := accepted_manual_budget_arithmetic_work_le value nonempty
  have equality := accepted_equality_work_le value nonempty
  have outer := outer_certificate_charge_le value
  have first := Nat.add_le_add monic squarefree
  have second := Nat.add_le_add first ddfCap
  have third := Nat.add_le_add second source
  have fourth := Nat.add_le_add third selector
  have fifth := Nat.add_le_add fourth edf
  have sixth := Nat.add_le_add fifth sort
  have seventh := Nat.add_le_add sixth host
  have eighth := Nat.add_le_add seventh roots
  have ninth := Nat.add_le_add eighth certificate
  have tenth := Nat.add_le_add ninth arithmetic
  have eleventh := Nat.add_le_add tenth equality
  have twelfth := Nat.add_le_add eleventh outer
  unfold checkedRouteCharge checkedRouteCap
  dsimp only
  exact twelfth

theorem checked_route_manual_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    factorManualOuter value = some
      ({ leading := (trimWords value).getLast nonempty,
         entries := PolynomialFinalSort63.sort
           (asEntries (PolynomialFactorPipeline63.monicRun
             (normalized value nonempty))) } : PolynomialNormalization63.Result) := by
  rw [factor_manual_outer_eq_public]
  exact PolynomialCheckedRouteAudit63.accepted_checked_route value nonempty

private theorem checked_route_cap_le_four (degree : Nat)
    (small : degree ≤ 4) :
    checkedRouteCap 6 degree ≤ checkedRouteCap 6 4 := by
  interval_cases degree <;> decide +kernel

theorem checked_route_cap_six_four_value :
    checkedRouteCap 6 4 = 2544555595493540 := by
  decide +kernel

theorem chosen_checked_route_accounted
    (aad left₁ left₂ left₃ right₁ right₂ right₃ tag : Word)
    (aadBytes ciphertextBytes : Nat) (different : left₁ ≠ right₁) :
    let coefficients := GCMNonceReuse.authenticationPolynomialWords
      (GCM63FramedPolynomial.pythonFramed [aad]
        [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (GCM63FramedPolynomial.csharpFramed [aad]
        [right₁, right₂, right₃] aadBytes ciphertextBytes) tag
    ∃ (nonempty : trimWords coefficients ≠ []),
      PolynomialCertificateOuterWork63.factorManualOuter coefficients =
        some (PolynomialFinalSort63.factorNonzero coefficients nonempty) ∧
      checkedRouteCharge coefficients nonempty ≤ checkedRouteCap 6 4 := by
  dsimp only
  have nonempty := GCM63FieldDegreeCap.equal_frame_three_block_nonempty
    aad left₁ left₂ left₃ right₁ right₂ right₃ tag
    aadBytes ciphertextBytes different
  have degree := GCM63FieldDegreeCap.equal_frame_three_block_degree_le_four
    aad left₁ left₂ left₃ right₁ right₂ right₃ tag
    aadBytes ciphertextBytes
  have lengthSix : (GCMNonceReuse.authenticationPolynomialWords
      (GCM63FramedPolynomial.pythonFramed [aad]
        [left₁, left₂, left₃] aadBytes ciphertextBytes)
      (GCM63FramedPolynomial.csharpFramed [aad]
        [right₁, right₂, right₃] aadBytes ciphertextBytes) tag).length = 6 := by
    rw [GCM63FieldDegreeCap.equal_frame_three_block_coefficients]
    simp
  have charge := checked_route_charge_le _ nonempty degree
  have cap := checked_route_cap_le_four _ degree
  rw [lengthSix] at charge
  refine ⟨nonempty, ?_, charge.trans cap⟩
  rw [PolynomialCertificateOuterWork63.factor_manual_outer_eq_public]
  exact PolynomialPostcondition63.factor_accepts _ nonempty

end Cryptopals.PolynomialCheckedRouteComposedWork63
