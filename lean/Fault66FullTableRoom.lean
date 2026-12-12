import FiniteTwoLossFraction
import Fault66AdaptiveHazardBudget
import Fault66UniformScalarSampler
import Fault66AcceptedTableMixture

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 30000
set_option exponentiation.threshold 500000

/-! Quantify the two actual losses: prior-input scalar collisions and
the 256-word raw-table rejection event. Each occupies at most one part
in 8194 of its respective finite source space. -/
namespace Cryptopals.Fault66FullTableRoom

open Cryptopals.Fault66AdaptiveHazardBudget
open Cryptopals.Fault66UniformScalarSampler
open Cryptopals.Fault66AcceptedTableMixture
open Cryptopals.Fault66IdealPerPointNumerics
open Cryptopals.FiniteTwoLossFraction

attribute [local irreducible] Finset.univ

abbrev half : Nat := 2 ^ 124
private abbrev RawTable := Fin 256 → Fin (2 * half)

theorem collision_room_8194 :
    8194 * (allocatedTrials * callsPerTrial * callsPerTrial) ≤
      Cryptopals.ConcreteCurve.challenge60Order - 1 := by
  decide

theorem rejected_tables_eq_complement :
    (Finset.univ \ successfulTables : Finset RawTable) =
      Cryptopals.Rsa39GeneralSampler.rawUpperRejectedTable
        1 half scalarBound := by
  classical
  ext table
  simp only [Finset.mem_sdiff, Finset.mem_univ, true_and,
    successfulTables, Cryptopals.Rsa39FirstPrimeLaw.successEvent,
    Finset.mem_filter, not_not]
  exact Cryptopals.Rsa39GeneralSampler.firstGood_none_iff_upper_table
    1 half scalarBound table

theorem rejected_table_room_8194 :
    8194 *
        (Cryptopals.Rsa39GeneralSampler.rawUpperRejectedTable
          1 half scalarBound).card ≤
      (2 * half) ^ 256 := by
  rw [Cryptopals.Rsa39GeneralSampler.rawUpperRejectedTable_card
    1 half scalarBound (by positivity) scalar_bound_range.2]
  have rejected : 2 * half - scalarBound ≤ half := by
    have lower : half ≤ scalarBound := by decide
    omega
  have raised := Nat.pow_le_pow_left rejected 256
  have small : 8194 ≤ 2 ^ 256 := by decide
  calc
    8194 * (2 * half - scalarBound) ^ 256 ≤
        8194 * half ^ 256 := Nat.mul_le_mul_left _ raised
    _ ≤ 2 ^ 256 * half ^ 256 := Nat.mul_le_mul_right _ small
    _ = (2 * half) ^ 256 := by rw [mul_pow]

theorem full_table_ideal_fraction
    (bad safe : Nat)
    (badCap : bad ≤ allocatedTrials * callsPerTrial * callsPerTrial)
    (safeCap : safe ≤ 264) :
    (Cryptopals.ConcreteCurve.challenge60Order - 1) *
        (2 * half) ^ 256 * idealTotalMass safe ≤
      4097 *
        (((Cryptopals.ConcreteCurve.challenge60Order - 1) - bad) *
          ((2 * half) ^ 256 -
            (Cryptopals.Rsa39GeneralSampler.rawUpperRejectedTable
              1 half scalarBound).card) *
          idealSuccessMass safe) := by
  apply two_losses_fit_4097
  · exact (Nat.mul_le_mul_left 8194 badCap).trans
      collision_room_8194
  · exact rejected_table_room_8194
  · exact ideal_fraction_at_least_one_in_4096 safe safeCap

end Cryptopals.Fault66FullTableRoom
