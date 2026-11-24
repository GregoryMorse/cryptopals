import PaddingSelectedCanonical48
import PaddingBlindedHybrid48
import PaddingJointGood48

set_option autoImplicit false
set_option maxHeartbeats 1000000

namespace Cryptopals.PaddingSelectedUnblind48
open Cryptopals.PaddingUnitPermutation48
open Cryptopals.PaddingBlindingSelect48
open Cryptopals.PaddingBlindedHybrid48
open Cryptopals.PaddingJointSource48
open Cryptopals.PaddingSelectedFiber48
open Cryptopals.PaddingSelectedCanonical48
open Cryptopals.PaddingAdaptiveResumeJoin129
open Cryptopals.PaddingSampledResume129
open Cryptopals.PaddingJointGood48

/-- A factor that takes a message to a unit prefix must itself be a unit. -/
theorem accepted_factor_coprime (message bound modulus : Nat)
    (factor : Fin modulus)
    (accepted : UnitPrefix bound modulus
      (multiplyResidue message modulus factor)) :
    Nat.Coprime factor.val modulus := by
  have productUnit : Nat.Coprime (message * factor.val) modulus := by
    change Nat.gcd (message * factor.val) modulus = 1
    rw [Nat.gcd_comm, Nat.gcd_rec]
    exact accepted.2.2
  exact (Nat.coprime_mul_iff_left.mp productUnit).2

theorem selected_blinded_value_eq (message modulus : Nat) (factor : Fin modulus) :
    blindedValue (message : Int) (factor.val : Int) (modulus : Int) =
      ((multiplyResidue message modulus factor).val : Int) := by
  simp only [blindedValue, multiplyResidue, Int.natCast_mod, Int.natCast_mul]

/-- The inverse of the selected accepted factor returns the canonical
    original residue after the controller recovers the blinded residue. -/
theorem selected_unblind_roundtrip (message bound modulus : Nat)
    (factor : Fin modulus) (canonicalMessage : message < modulus)
    (largeModulus : 1 < modulus)
    (accepted : UnitPrefix bound modulus
      (multiplyResidue message modulus factor)) :
    (((multiplyResidue message modulus factor).val : Int) *
      Cryptopals.RSA.inverse factor.val modulus) % (modulus : Int) = message := by
  have factorUnit := accepted_factor_coprime message bound modulus factor accepted
  have inverseLaw := Cryptopals.RSA.inverse_correct factor.val modulus
    largeModulus factorUnit
  rw [← selected_blinded_value_eq]
  exact unblind_roundtrip (message : Int) (factor.val : Int)
    (Cryptopals.RSA.inverse factor.val modulus) (modulus : Int)
    ⟨by positivity, by exact_mod_cast canonicalMessage⟩ inverseLaw

/-- Read the adaptive result for the least successful factor, then apply the
    same manual Euclidean inverse used in the round-trip theorem. -/
noncomputable def selectedUnblindedReadout
    (message blocks modulus space fuel draws : Nat)
    (factorWords : FactorWords modulus draws)
    (controllerWords : SourceWords129 modulus space) : Option Int := by
  classical
  match firstGoodIndex message (4 * blocks) modulus draws factorWords with
  | none => exact none
  | some index =>
      let factor := factorWords index
      let target := multiplyResidue message modulus factor
      exact unblindResult
        (hybridReadout129 (idealOracle (4 * blocks) modulus target)
          ((4 * blocks : Nat) : Int) modulus space fuel controllerWords)
        (Cryptopals.RSA.inverse factor.val modulus) (modulus : Int)

theorem good_pair_unblinds (message blocks modulus space fuel draws : Nat)
    (canonicalMessage : message < modulus) (largeModulus : 1 < modulus)
    (factorWords : FactorWords modulus draws)
    (controllerWords : SourceWords129 modulus space)
    (good : (factorWords, controllerWords) ∉ badPairs
      (badBlindingWords message (4 * blocks) modulus draws)
      (selectedControllerBad message blocks modulus space fuel draws
        (idealOracle (4 * blocks) modulus))) :
    selectedUnblindedReadout message blocks modulus space fuel draws
      factorWords controllerWords = some (message : Int) := by
  classical
  have components := good_pair_components
    (badBlindingWords message (4 * blocks) modulus draws)
    (selectedControllerBad message blocks modulus space fuel draws
      (idealOracle (4 * blocks) modulus)) factorWords controllerWords good
  have firstGood := components.1
  obtain ⟨index, selected⟩ := first_good_index_exists_of_not_bad
    message (4 * blocks) modulus draws factorWords firstGood
  let factor := factorWords index
  let target := multiplyResidue message modulus factor
  have accepted : UnitPrefix (4 * blocks) modulus target :=
    first_good_index_sound message (4 * blocks) modulus draws
      factorWords index selected
  have secondGood := components.2
  have selectedGood : controllerWords ∉ hybridFailure129 (target.val : Int)
      ((4 * blocks : Nat) : Int) (idealOracle (4 * blocks) modulus target)
      modulus space fuel := by
    simpa only [selectedControllerBad, selected] using secondGood
  have readout : hybridReadout129 (idealOracle (4 * blocks) modulus target)
      ((4 * blocks : Nat) : Int) modulus space fuel controllerWords =
        some (target.val : Int) := by
    have noFailure : ¬(hybridReadout129 (idealOracle (4 * blocks) modulus target)
        ((4 * blocks : Nat) : Int) modulus space fuel controllerWords ≠
          some (target.val : Int)) := by
      simpa only [hybridFailure129, Finset.mem_filter, Finset.mem_univ,
        true_and] using selectedGood
    exact not_not.mp noFailure
  have roundtrip := selected_unblind_roundtrip message (4 * blocks)
    modulus factor canonicalMessage largeModulus accepted
  simp only [selectedUnblindedReadout, selected, unblindResult]
  change Option.map
    (fun candidate => (candidate * Cryptopals.RSA.inverse factor.val modulus) %
      (modulus : Int))
    (hybridReadout129 (idealOracle (4 * blocks) modulus target)
      ((4 * blocks : Nat) : Int) modulus space fuel controllerWords) =
      some (message : Int)
  rw [readout]
  simpa only [Option.map_some] using congrArg some roundtrip

noncomputable def unitReadoutFailure
    (message blocks modulus space fuel draws : Nat) :
    Finset ((FactorWords modulus draws) × (SourceWords129 modulus space)) := by
  classical
  exact Finset.univ.filter (fun pair =>
    selectedUnblindedReadout message blocks modulus space fuel draws
      pair.1 pair.2 ≠ some (message : Int))

theorem not_unit_failure_recovers
    (message blocks modulus space fuel draws : Nat)
    (factorWords : FactorWords modulus draws)
    (controllerWords : SourceWords129 modulus space)
    (good : (factorWords, controllerWords) ∉
      unitReadoutFailure message blocks modulus space fuel draws) :
    selectedUnblindedReadout message blocks modulus space fuel draws
      factorWords controllerWords = some (message : Int) := by
  by_contra failed
  exact good (Finset.mem_filter.mpr ⟨Finset.mem_univ _, failed⟩)

theorem unit_failure_subset_bad_pairs
    (message blocks modulus space fuel draws : Nat)
    (canonicalMessage : message < modulus) (largeModulus : 1 < modulus) :
    unitReadoutFailure message blocks modulus space fuel draws ⊆
      badPairs
        (badBlindingWords message (4 * blocks) modulus draws)
        (selectedControllerBad message blocks modulus space fuel draws
          (idealOracle (4 * blocks) modulus)) := by
  classical
  intro pair failed
  by_contra good
  have recovered := good_pair_unblinds message blocks modulus space fuel draws
    canonicalMessage largeModulus pair.1 pair.2 good
  exact (Finset.mem_filter.mp failed).2 recovered

/-- The counted event now includes actual failure to recover the canonical
    original residue, not merely a failed blinded controller readout. -/
theorem unit_recovery_failure_count_128
    (message blocks p q space fuel : Nat)
    (primeP : p.Prime) (primeQ : q.Prime) (distinct : p ≠ q)
    (unitMessage : Nat.Coprime message (p * q))
    (canonicalMessage : message < p * q) (blocksPositive : 0 < blocks)
    (wide : 6 * (4 * blocks) ≤ p * q)
    (byteWidth : p * q < 65536 * (4 * blocks))
    (within : p * q ≤ space) (half : space ≤ 2 * (p * q)) :
    (unitReadoutFailure message blocks (p * q) space fuel (129 * 262144)).card *
        2 ^ 128 ≤
      (p * q) ^ (129 * 262144) *
        space ^ (Cryptopals.PaddingSecurityBudget47.recoveryTrialsFor 130 (p * q) *
          Cryptopals.PaddingSecurityBudget47.samplerAttemptsFor 130
            (Cryptopals.PaddingSecurityBudget47.recoveryTrialsFor 130 (p * q))) := by
  have modulusLarge : 1 < p * q := one_lt_mul'' primeP.one_lt primeQ.one_lt
  have subset := unit_failure_subset_bad_pairs message blocks (p * q) space fuel
    (129 * 262144) canonicalMessage modulusLarge
  calc
    (unitReadoutFailure message blocks (p * q) space fuel (129 * 262144)).card *
        2 ^ 128 ≤
      (badPairs
        (badBlindingWords message (4 * blocks) (p * q) (129 * 262144))
        (selectedControllerBad message blocks (p * q) space fuel
          (129 * 262144) (idealOracle (4 * blocks) (p * q)))).card * 2 ^ 128 :=
      Nat.mul_le_mul_right _ (Finset.card_le_card subset)
    _ ≤ _ := canonical_selected_bad_count_128 message blocks p q space fuel
      primeP primeQ distinct unitMessage blocksPositive wide byteWidth within half

end Cryptopals.PaddingSelectedUnblind48
