import PaddingOracleHistory
import ModularArithmetic

set_option autoImplicit false

/-! The generic 3B<=n interval domain alone does not imply uniqueness.
This is not a counterexample to the actual byte-width admission n/B>=256. -/
namespace Cryptopals.PaddingDomainBoundary
open PaddingIntervals PaddingOracleHistory

theorem reflected_accepted (b value : Int) (positive : 0 < b)
    (accepted : PrefixAccepted value (5 * b - 1) b) :
    PrefixAccepted (-value) (5 * b - 1) b := by
  have modulusPositive : 0 < 5 * b - 1 := by omega
  have remainderPositive : 0 < value % (5 * b - 1) := by
    have lower := accepted.1
    omega
  have notDivides : ¬(5 * b - 1) ∣ value := by
    intro divides
    have zero := Int.emod_eq_zero_of_dvd divides
    omega
  unfold PrefixAccepted
  rw [Int.neg_emod, ite_eq_right notDivides, ← Int.eq_natAbs_of_nonneg (by omega : 0 ≤ 5 * b - 1)]
  have lower := accepted.1
  have upper := accepted.2
  omega

theorem reflection_exact (b value : Int) (positive : 0 < b) :
    PrefixAccepted (-value) (5 * b - 1) b ↔ PrefixAccepted value (5 * b - 1) b := by
  constructor
  · intro accepted
    simpa only [Int.neg_neg] using reflected_accepted b (-value) positive accepted
  · exact reflected_accepted b value positive

theorem mirror_oracle (b message multiplier : Int) (positive : 0 < b) :
    PrefixAccepted ((5 * b - 1 - message) * multiplier) (5 * b - 1) b ↔
      PrefixAccepted (message * multiplier) (5 * b - 1) b := by
  have residue : ((5 * b - 1 - message) * multiplier) % (5 * b - 1) =
      (-(message * multiplier)) % (5 * b - 1) := by
    calc
      _ = ((5 * b - 1) * multiplier + -(message * multiplier)) % (5 * b - 1) := by
        rw [Int.sub_mul]
        rfl
      _ = (-(message * multiplier)) % (5 * b - 1) := by
        rw [Int.add_emod, Int.mul_emod_right, Int.zero_add, Int.emod_emod]
  have transported : PrefixAccepted ((5 * b - 1 - message) * multiplier) (5 * b - 1) b ↔
      PrefixAccepted (-(message * multiplier)) (5 * b - 1) b := by
    unfold PrefixAccepted
    rw [residue]
  exact transported.trans (reflection_exact b (message * multiplier) positive)

theorem same_history (multipliers : List Int) (b message : Int) (positive : 0 < b) :
    Matches multipliers (5 * b - 1 - message) (5 * b - 1) b ↔
      Matches multipliers message (5 * b - 1) b := by
  constructor
  · intro matched multiplier member
    exact (mirror_oracle b message multiplier positive).mp (matched multiplier member)
  · intro matched multiplier member
    exact (mirror_oracle b message multiplier positive).mpr (matched multiplier member)

theorem concrete_weak_domain :
    (327679 : Int) % 2 = 1 ∧ 3 * (65536 : Int) < 327679 ∧
      (327679 : Nat) = 11 * 29789 ∧
      Nat.gcd 131072 327679 = 1 ∧ Nat.gcd 196607 327679 = 1 ∧
      PrefixAccepted 131072 327679 65536 ∧ PrefixAccepted 196607 327679 65536 ∧
      (131072 : Int) ≠ 196607 := by
  unfold PrefixAccepted
  decide +kernel

theorem concrete_same_oracle (multiplier : Int) :
    PrefixAccepted ((196607 : Int) * multiplier) 327679 65536 ↔
      PrefixAccepted ((131072 : Int) * multiplier) 327679 65536 :=
  mirror_oracle 65536 131072 multiplier (by decide)

theorem no_singleton_history (intervals : List Interval) (history : List Int)
    (represented : Represents intervals history 327679 65536)
    (matched : Matches history 131072 327679 65536) :
    ¬∃ value : Int, intervals = [(value, value)] := by
  rintro ⟨value, same⟩
  rw [same] at represented
  have mirrored : Matches history 196607 327679 65536 :=
    (same_history history 65536 131072 (by decide)).mpr matched
  have first := singleton_representation_recovers value 131072 327679 65536 history
    (by decide) represented (by unfold PrefixAccepted; decide) matched
  have second := singleton_representation_recovers value 196607 327679 65536 history
    (by decide) represented (by unfold PrefixAccepted; decide) mirrored
  omega

theorem public_ciphertexts_distinct :
    ModularArithmetic.powMod 131072 7 327679 ≠ ModularArithmetic.powMod 196607 7 327679 := by
  decide +kernel

theorem example_outside_actual_byte_domain :
    ¬(256 * (65536 : Int) ≤ 327679) := by decide

end Cryptopals.PaddingDomainBoundary
