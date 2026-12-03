import PolynomialCheckedUniformSubledger63
import PolynomialManualSortsBitWork63

set_option autoImplicit false
set_option Elab.async false

/-! Uniform bit-position account for the admitted checked-route controls
outside EDF. List/word operations are charged 1024 bit positions and bounded
native integer arithmetic 4096 per existing abstract arithmetic unit. This
is a source-operation cost contract, not a whole-host theorem. -/
namespace Cryptopals.PolynomialCheckedRouteHostBitWork63

open GF128WordPolynomial GF128WordDivision PolynomialNormalization63
open PolynomialCheckedUniformSubledger63
open PolynomialCheckedSourceSelectorAggregateBitWork63
open PolynomialManualSortsBitWork63
open PolynomialPublicFactorHostWork63 PolynomialWordRootReadoutWork63
open PolynomialCertificateNoDivision63 PolynomialCertificateEqualityWork63
open PolynomialCertificateOuterWork63

abbrev Word := GF128Bit.Word

def outerBitCharge (value : List Word) : Nat :=
  let trimmed := outerTrimWithWork value
  1024 * (trimmed.inspected + trimmed.allocated +
    (lastWithWork trimmed.result).2) +
    128 * trimmed.zeroComparisons + 128

def outerBitCap (length : Nat) : Nat := 3200 * length + 2176

theorem outer_bit_charge_le (value : List Word) :
    outerBitCharge value <= outerBitCap value.length := by
  have trimmed := GF128WordTraceLength63.trimWords_length_le value
  have last := last_with_work_le_length (trimWords value)
  change (lastWithWork (trimWords value)).2 <=
    (trimWords value).length + 1 at last
  unfold outerBitCharge outerBitCap outerTrimWithWork
  dsimp only
  omega

noncomputable def hostControlBitCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  1024 * (acceptedHostSteps value nonempty +
    acceptedRootWork value nonempty) +
    4096 * acceptedManualBudgetArithmeticWork value nonempty +
    acceptedEqualityWork value nonempty +
    outerBitCharge value

def hostControlBitCap (length degree : Nat) : Nat :=
  1024 * (144 * degree + degree * (degree + 4)) +
    4096 * ((degree + 2 * degree) * (degree + 1)) +
    (130 * (degree + 1) + 1) +
    outerBitCap length

theorem host_control_bit_charge_le (value : List Word)
    (nonempty : trimWords value ≠ []) :
    hostControlBitCharge value nonempty <=
      hostControlBitCap value.length (denote value).natDegree := by
  have host := accepted_host_steps_le value nonempty
  have roots := accepted_root_work_le_degree value nonempty
  have arithmetic := accepted_manual_budget_arithmetic_work_le value nonempty
  have equality := accepted_equality_work_le value nonempty
  have outer := outer_bit_charge_le value
  unfold hostControlBitCharge hostControlBitCap
  exact Nat.add_le_add
    (Nat.add_le_add
      (Nat.add_le_add
        (Nat.mul_le_mul_left 1024 (Nat.add_le_add host roots))
        (Nat.mul_le_mul_left 4096 arithmetic)) equality) outer

noncomputable def expandedBitCharge (value : List Word)
    (nonempty : trimWords value ≠ []) : Nat :=
  let input := normalized value nonempty
  partialBitCharge value nonempty +
    checkedSourceSelectorBitCharge input +
    bothSortsBitCharge value nonempty +
    hostControlBitCharge value nonempty

def expandedBitCap (length degree : Nat) : Nat :=
  partialBitCap length degree + 2542052761313280 + 139264 +
    hostControlBitCap length degree

theorem expanded_bit_charge_le (value : List Word)
    (nonempty : trimWords value ≠ [])
    (degreeBound : (denote value).natDegree <= 4) :
    expandedBitCharge value nonempty <=
      expandedBitCap value.length (denote value).natDegree := by
  let input := normalized value nonempty
  have normalizedDegree : (denote input.value).natDegree =
      (denote value).natDegree := normalized_degree value nonempty
  have partBound := partial_bit_charge_le value nonempty degreeBound
  have selector := checked_source_selector_bit_charge_le_degree_four
    input (by rw [normalizedDegree]; exact degreeBound)
  have sorts := admitted_both_sorts_bit_cap value nonempty degreeBound
  have host := host_control_bit_charge_le value nonempty
  unfold expandedBitCharge expandedBitCap
  dsimp only
  exact Nat.add_le_add
    (Nat.add_le_add (Nat.add_le_add partBound selector) sorts) host

theorem expanded_bit_cap_six_four_value :
    expandedBitCap 6 4 = 2544552582035083 := by
  decide +kernel

private theorem expanded_bit_cap_le_four (degree : Nat) (small : degree <= 4) :
    expandedBitCap 6 degree <= expandedBitCap 6 4 := by
  interval_cases degree <;> decide +kernel

theorem admitted_expanded_bit_charge_le (value : List Word)
    (nonempty : trimWords value ≠ [])
    (lengthSix : value.length = 6)
    (degreeBound : (denote value).natDegree <= 4) :
    expandedBitCharge value nonempty <= 2544552582035083 := by
  calc
    expandedBitCharge value nonempty <=
        expandedBitCap value.length (denote value).natDegree :=
      expanded_bit_charge_le value nonempty degreeBound
    _ = expandedBitCap 6 (denote value).natDegree := by rw [lengthSix]
    _ <= expandedBitCap 6 4 :=
      expanded_bit_cap_le_four _ degreeBound
    _ = 2544552582035083 := expanded_bit_cap_six_four_value

theorem chosen_expanded_bit_charge_le
    (aad left1 left2 left3 right1 right2 right3 tag : Word)
    (aadBytes ciphertextBytes : Nat) (different : left1 ≠ right1) :
    let coefficients := GCMNonceReuse.authenticationPolynomialWords
      (GCM63FramedPolynomial.pythonFramed [aad]
        [left1, left2, left3] aadBytes ciphertextBytes)
      (GCM63FramedPolynomial.csharpFramed [aad]
        [right1, right2, right3] aadBytes ciphertextBytes) tag
    ∃ (nonempty : trimWords coefficients ≠ []),
      expandedBitCharge coefficients nonempty <= 2544552582035083 := by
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
  exact ⟨nonempty,
    admitted_expanded_bit_charge_le _ nonempty lengthSix degree⟩

end Cryptopals.PolynomialCheckedRouteHostBitWork63
