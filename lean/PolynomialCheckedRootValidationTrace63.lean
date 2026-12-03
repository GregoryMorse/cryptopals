import PolynomialRootValidationBitWork63
import PolynomialCheckedHostReadoutTrace63

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000
set_option maxHeartbeats 1000000

/-! Replay the source's post-factorization root remainder checks before
returning the host-order words. The check short-circuits on a nonzero
remainder; the admitted checked factorizer proves this never occurs. -/
namespace Cryptopals.PolynomialCheckedRootValidationTrace63

open GF128WordPolynomial GF128WordDivision
open PolynomialWordRootReadout63 PolynomialWordRootReadoutWork63
open PolynomialRootValidationBitWork63
open PolynomialCheckedAcceptedRouteTrace63
open PolynomialCheckedHostReadoutTrace63

abbrev Word := GF128Bit.Word

def checkedRootWork (value : List Word) : List Word → Bool × Nat
  | [] => (true, 0)
  | root :: rest =>
      let check := GF128WordDivisionBitWork63.divideWordsWithBitWork
        value [root, 1] (linear_divisor_nonempty root)
      if check.remainder == [] then
        let tail := checkedRootWork value rest
        (tail.1, check.bitCharge + divisionCellBitCharge value root + 1 + tail.2)
      else
        (false, check.bitCharge + divisionCellBitCharge value root + 1)

theorem checked_root_work_of_all_pass (value items : List Word)
    (good : ∀ root ∈ items,
      (GF128WordDivisionBitWork63.divideWordsWithBitWork
        value [root, 1] (linear_divisor_nonempty root)).remainder = []) :
    checkedRootWork value items =
      (true, validationBitCharge value items +
        validationCellBitCharge value items) := by
  induction items with
  | nil => rfl
  | cons root rest ih =>
      have head := good root List.mem_cons_self
      have tail := ih (fun later member =>
        good later (List.mem_cons_of_mem root member))
      simp only [checkedRootWork, validationBitCharge, validationCellBitCharge]
      rw [head]
      simp [tail]
      omega

theorem accepted_root_check_pass (value : List Word)
    (nonempty : trimWords value ≠ []) :
    let roots := (rootsOfResultWord
      (PolynomialFinalSort63.factorNonzero value nonempty)).map Prod.fst
    checkedRootWork value roots =
      (true, validationBitCharge value roots +
        validationCellBitCharge value roots) := by
  dsimp only
  apply checked_root_work_of_all_pass
  intro root member
  exact accepted_root_checked_remainder_zero value nonempty root member

def hostWithRootValidationWork (value : List Word)
    (nonempty : trimWords value ≠ []) : Option (List Word) × Nat :=
  let accepted := acceptedRouteWithWork value nonempty
  match accepted.1 with
  | none => (none, accepted.2)
  | some result =>
      let roots := rootsWithWork result.entries
      let candidates := roots.1.map Prod.fst
      let checked := checkedRootWork value candidates
      let accumulated := accepted.2 + roots.2 + checked.2 + 128 * candidates.length
      if checked.1 then
        let encoded := GF128HostConversionWork63.reverseWordsWithSteps candidates
        (some encoded.1, accumulated + encoded.2)
      else
        (none, accumulated)

theorem admitted_host_result (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (hostWithRootValidationWork value nonempty).1 =
      PolynomialWordRootReadout63.computedHostBlocks value := by
  unfold hostWithRootValidationWork
  dsimp only
  rw [accepted_route_result,
    PolynomialPostcondition63.factor_accepts value nonempty]
  dsimp only
  rw [accepted_roots_with_work_result]
  rw [accepted_root_check_pass]
  dsimp only
  exact (PolynomialWordRootReadout63.computed_host_blocks_nonzero
    value nonempty).symm

theorem admitted_host_charge (value : List Word)
    (nonempty : trimWords value ≠ []) :
    (hostWithRootValidationWork value nonempty).2 =
      (hostBlocksWithWork value nonempty).2 +
      validationBitCharge value
        ((rootsOfResultWord
          (PolynomialFinalSort63.factorNonzero value nonempty)).map Prod.fst) +
      validationCellBitCharge value
        ((rootsOfResultWord
          (PolynomialFinalSort63.factorNonzero value nonempty)).map Prod.fst) +
      128 * (rootsOfResultWord
        (PolynomialFinalSort63.factorNonzero value nonempty)).length := by
  unfold hostWithRootValidationWork hostBlocksWithWork
  dsimp only
  rw [accepted_route_result,
    PolynomialPostcondition63.factor_accepts value nonempty]
  dsimp only
  rw [accepted_roots_with_work_result]
  rw [accepted_root_check_pass]
  simp only [List.length_map, ite_true]
  omega

theorem admitted_host_charge_cap (value : List Word)
    (nonempty : trimWords value ≠ [])
    (width : value.length ≤ 6)
    (degree : (denote value).natDegree ≤ 4)
    (oldCap : (hostBlocksWithWork value nonempty).2 ≤
      2544555801310450) :
    (hostWithRootValidationWork value nonempty).2 ≤
      2544557021954806 := by
  have validation := admitted_validation_bit_cap value nonempty width degree
  have cells := admitted_validation_cell_bit_cap value nonempty width degree
  have rootCount := accepted_roots_count_le_degree value nonempty
  simp only [List.length_map] at rootCount
  rw [admitted_host_charge]
  omega
end Cryptopals.PolynomialCheckedRootValidationTrace63