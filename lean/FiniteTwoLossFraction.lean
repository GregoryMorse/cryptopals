import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Two independent finite losses, each at most one part in 8194,
still leave enough room for a 4097-to-1 success bound when the ideal
outcome mass has a 4096-to-1 bound. -/
namespace Cryptopals.FiniteTwoLossFraction

theorem accepted_rejected_partition
    {Source : Type*} [Fintype Source] [DecidableEq Source]
    (accepted : Finset Source) :
    accepted.card + (Finset.univ \ accepted).card =
      Fintype.card Source := by
  have partition := Finset.card_sdiff_add_card_eq_card
    (Finset.subset_univ accepted)
  simpa only [Finset.card_univ, Nat.add_comm] using partition

theorem two_losses_fit_4097
    (keys tables badKeys rejectedTables total success : Nat)
    (keyRoom : 8194 * badKeys ≤ keys)
    (tableRoom : 8194 * rejectedTables ≤ tables)
    (ideal : total ≤ 4096 * success) :
    keys * tables * total ≤
      4097 * ((keys - badKeys) * (tables - rejectedTables) * success) := by
  let freshKeys := keys - badKeys
  let freshTables := tables - rejectedTables
  have keyBound : 8193 * keys ≤ 8194 * freshKeys := by
    dsimp [freshKeys]
    omega
  have tableBound : 8193 * tables ≤ 8194 * freshTables := by
    dsimp [freshTables]
    omega
  have productBound := Nat.mul_le_mul keyBound tableBound
  have coefficient : 4096 * 8194 * 8194 ≤
      4097 * 8193 * 8193 := by decide
  have scaled :
      (8194 * 8194) * (4096 * (keys * tables)) ≤
        (8194 * 8194) *
          (4097 * (freshKeys * freshTables)) := by
    calc
      (8194 * 8194) * (4096 * (keys * tables)) =
          (4096 * 8194 * 8194) * (keys * tables) := by ring
      _ ≤ (4097 * 8193 * 8193) * (keys * tables) :=
        Nat.mul_le_mul_right _ coefficient
      _ = 4097 * ((8193 * keys) * (8193 * tables)) := by ring
      _ ≤ 4097 * ((8194 * freshKeys) *
          (8194 * freshTables)) :=
        Nat.mul_le_mul_left _ productBound
      _ = (8194 * 8194) *
          (4097 * (freshKeys * freshTables)) := by ring
  have fraction : 4096 * (keys * tables) ≤
      4097 * (freshKeys * freshTables) := by
    omega
  calc
    keys * tables * total ≤
        keys * tables * (4096 * success) :=
      Nat.mul_le_mul_left _ ideal
    _ = (4096 * (keys * tables)) * success := by ring
    _ ≤ (4097 * (freshKeys * freshTables)) * success :=
      Nat.mul_le_mul_right _ fraction
    _ = 4097 * (freshKeys * freshTables * success) := by ring
    _ = 4097 * ((keys - badKeys) *
        (tables - rejectedTables) * success) := rfl

end Cryptopals.FiniteTwoLossFraction
