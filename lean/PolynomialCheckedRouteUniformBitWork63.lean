import PolynomialCheckedRouteHostBitWork63
import PolynomialCheckedSourceEdfUniformBitWork63
import EdfCubicExponentBuildAggregate63

set_option autoImplicit false
set_option Elab.async false

/-! Compose the thirteen source-shaped checked-route terms using one
bit-position convention. This is the accounted route; complete host source
correspondence and the additional root-remainder check are separate gates. -/
namespace Cryptopals.PolynomialCheckedRouteUniformBitWork63

open GF128WordPolynomial GF128WordDivision PolynomialNormalization63
open PolynomialCheckedRouteHostBitWork63
open PolynomialCheckedSourceEdfUniformBitWork63
open PolynomialCertificateOuterWork63

abbrev Word := GF128Bit.Word

noncomputable def fullAccountedBitCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  expandedBitCharge value nonempty +
    checkedSourceEdfBitCharge (normalized value nonempty) +
    EdfCubicExponentBuildAggregate63.checkedBuildCharge
      (normalized value nonempty)

def fullAccountedBitCap (length degree : Nat) : Nat :=
  expandedBitCap length degree + 2 * degree * localBitCap degree + 6500352

theorem full_accounted_bit_charge_le (value : List Word)
    (nonempty : trimWords value ≠ [])
    (degreeBound : (denote value).natDegree <= 4) :
    fullAccountedBitCharge value nonempty <=
      fullAccountedBitCap value.length (denote value).natDegree := by
  have host := expanded_bit_charge_le value nonempty degreeBound
  have edf := checked_source_edf_bit_charge_le_degree (normalized value nonempty)
  rw [normalized_degree value nonempty] at edf
  have build := EdfCubicExponentBuildAggregate63.checked_build_charge_degree_four
    (normalized value nonempty)
    (by rw [normalized_degree value nonempty]; exact degreeBound)
  unfold fullAccountedBitCharge fullAccountedBitCap
  exact Nat.add_le_add (Nat.add_le_add host edf) build

theorem full_bit_cap_le_four (degree : Nat) (small : degree <= 4) :
    fullAccountedBitCap 6 degree <= fullAccountedBitCap 6 4 := by
  interval_cases degree <;> decide +kernel

theorem chosen_full_accounted_result_and_bits
    (aad left1 left2 left3 right1 right2 right3 tag : Word)
    (aadBytes ciphertextBytes : Nat) (different : left1 ≠ right1) :
    let coefficients := GCMNonceReuse.authenticationPolynomialWords
      (GCM63FramedPolynomial.pythonFramed [aad]
        [left1, left2, left3] aadBytes ciphertextBytes)
      (GCM63FramedPolynomial.csharpFramed [aad]
        [right1, right2, right3] aadBytes ciphertextBytes) tag
    ∃ (nonempty : trimWords coefficients ≠ []),
      factorManualOuter coefficients =
        some (PolynomialFinalSort63.factorNonzero coefficients nonempty) ∧
      fullAccountedBitCharge coefficients nonempty <=
        fullAccountedBitCap 6 4 := by
  dsimp only
  have nonempty := GCM63FieldDegreeCap.equal_frame_three_block_nonempty
    aad left1 left2 left3 right1 right2 right3 tag
    aadBytes ciphertextBytes different
  have degree := GCM63FieldDegreeCap.equal_frame_three_block_degree_le_four
    aad left1 left2 left3 right1 right2 right3 tag
    aadBytes ciphertextBytes
  have lengthSix : (GCMNonceReuse.authenticationPolynomialWords
      (GCM63FramedPolynomial.pythonFramed [aad]
        [left1, left2, left3] aadBytes ciphertextBytes)
      (GCM63FramedPolynomial.csharpFramed [aad]
        [right1, right2, right3] aadBytes ciphertextBytes) tag).length = 6 := by
    rw [GCM63FieldDegreeCap.equal_frame_three_block_coefficients]
    simp
  have charged := full_accounted_bit_charge_le _ nonempty degree
  have cap := full_bit_cap_le_four _ degree
  refine ⟨nonempty, ?_, ?_⟩
  · rw [factor_manual_outer_eq_public]
    exact PolynomialPostcondition63.factor_accepts _ nonempty
  · rw [lengthSix] at charged
    exact charged.trans cap

theorem full_accounted_bit_cap_six_four_value :
    fullAccountedBitCap 6 4 = 2544558742900363 := by
  decide +kernel

theorem chosen_full_accounted_result_and_numeric_bits
    (aad left1 left2 left3 right1 right2 right3 tag : Word)
    (aadBytes ciphertextBytes : Nat) (different : left1 ≠ right1) :
    let coefficients := GCMNonceReuse.authenticationPolynomialWords
      (GCM63FramedPolynomial.pythonFramed [aad]
        [left1, left2, left3] aadBytes ciphertextBytes)
      (GCM63FramedPolynomial.csharpFramed [aad]
        [right1, right2, right3] aadBytes ciphertextBytes) tag
    ∃ (nonempty : trimWords coefficients ≠ []),
      factorManualOuter coefficients =
        some (PolynomialFinalSort63.factorNonzero coefficients nonempty) ∧
      fullAccountedBitCharge coefficients nonempty <= 2544558742900363 := by
  obtain ⟨nonempty, result, charge⟩ := chosen_full_accounted_result_and_bits
    aad left1 left2 left3 right1 right2 right3 tag
    aadBytes ciphertextBytes different
  exact ⟨nonempty, result,
    charge.trans_eq full_accounted_bit_cap_six_four_value⟩

end Cryptopals.PolynomialCheckedRouteUniformBitWork63
