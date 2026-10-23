import RC4ReferenceObservableGuard
import RC4ReferenceL1
import RC4ScoreMomentReference

set_option autoImplicit false

/-! The fixed published table passes the host's observable guard. This is
only finite arithmetic on the saved table, never a population-law claim. -/
namespace Cryptopals.RC4FixedTableGuard56

open RC4ReferenceObservableGuard RC4ReferenceCounts RC4ReferenceCountCaps

abbrev Byte := Fin 256

def rows : Fin 2 → Byte → Nat := RC4ScoreMomentReference.counts
def modes (position : Fin 2) : Byte := if position = 0 then 240 else 224

theorem rows_total (position : Fin 2) : (∑ value : Byte, rows position value) = sampleCount := by
  fin_cases position
  · exact z16Count_total
  · exact z32Count_total

theorem rows_discrete_guard : DiscreteGuard rows modes := by
  constructor
  · intro position value
    fin_cases position
    · have := z16_min_count value; change 137209261181 ≤ z16Count value; omega
    · have := z32_min_count value; change 137209261181 ≤ z32Count value; omega
  · intro position value
    fin_cases position
    · have := z16_max_count value; change z16Count value ≤ 142391746746; omega
    · have := z32_max_count value; change z32Count value ≤ 142391746746; omega
  · intro position value different
    fin_cases position
    · change value ≠ 240 at different
      have := z16Count_mode_margin value different
      change z16Count value + 2592348203 ≤ z16Count 240
      omega
    · change value ≠ 224 at different
      have := z32Count_mode_margin value different
      change z32Count value + 2592348203 ≤ z32Count 224
      omega
  · intro position shift
    have identity (counts : Byte → Nat) :
        (∑ value : Byte, |(counts (value ^^^ shift) : Int) - counts value|) =
          (RC4ReferenceL1Core.xorL1 counts shift : Int) := by
      simp only [RC4ReferenceL1Core.xorL1, Nat.cast_sum, Nat.cast_add]
      apply Finset.sum_congr rfl
      intro value _
      by_cases small : counts (value ^^^ shift) ≤ counts value
      · rw [abs_of_nonpos (by omega), Nat.sub_eq_zero_of_le small,
          Nat.cast_zero, add_zero, Nat.cast_sub small]
        omega
      · have reversed : counts value ≤ counts (value ^^^ shift) := by omega
        rw [abs_of_nonneg (by omega), Nat.sub_eq_zero_of_le reversed,
          Nat.cast_zero, zero_add, Nat.cast_sub reversed]
    fin_cases position
    · change (∑ value : Byte, |(z16Count (value ^^^ shift) : Int) - z16Count value|) ≤ _
      rw [identity]
      exact_mod_cast (RC4ReferenceL1.z16_l1_bound shift).trans (by decide : 52922596252 ≤ 82427965852)
    · change (∑ value : Byte, |(z32Count (value ^^^ shift) : Int) - z32Count value|) ≤ _
      rw [identity]
      exact_mod_cast (RC4ReferenceL1.z32_l1_bound shift).trans (by decide : 44877119684 ≤ 82427965852)

theorem first_max_eq_mode (position : Fin 2) : firstMax (rows position) = modes position := by
  by_contra different
  have gap := rows_discrete_guard.modeGap position (firstMax (rows position)) different
  have maximal := first_max_ge (rows position) (modes position)
  omega

theorem fixed_table_host_guard : hostGuardBool rows = true := by
  have totals : ((List.finRange 2).all fun position =>
      decide ((∑ value : Byte, rows position value) = sampleCount)) = true := by
    simp only [List.all_eq_true, decide_eq_true_eq]
    exact fun position _ => rows_total position
  rw [hostGuardBool, totals, Bool.true_and]
  have same : (fun position => firstMax (rows position)) = modes := funext first_max_eq_mode
  rw [same]
  exact (guard_bool_iff rows modes).mpr rows_discrete_guard

end Cryptopals.RC4FixedTableGuard56
