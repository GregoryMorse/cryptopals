import GeneratedRSA61LocalLog
import Mathlib.Data.ZMod.Units

set_option autoImplicit false
set_option Elab.async false

/-! Lift an admitted local logarithm into the multiplicative unit group,
which is the input domain of the counted projected-search constructor. -/
namespace Cryptopals.GeneratedRSA61UnitPower

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61SelectedOrders
open GeneratedRSA61LocalLog
open ConcreteDuplicateRSA61Inputs (signature message)
open ModularArithmetic

theorem admitted_unit_power (baseFactors : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat)
    (accepted : admitted baseFactors pair lucasWitness = true) :
    ∃ (base target : (ZMod (candidate baseFactors pair))ˣ)
      (exponent : Fin (candidate baseFactors pair - 1)),
      (base : ZMod (candidate baseFactors pair)) = signature ∧
      (target : ZMod (candidate baseFactors pair)) = message ∧
      orderOf base = candidate baseFactors pair - 1 ∧
      target = base ^ exponent.val := by
  let n := candidate baseFactors pair
  have prime := admitted_prime baseFactors pair lucasWitness accepted
  have : NeZero n := ⟨by
    change candidate baseFactors pair ≠ 0
    exact prime.ne_zero⟩
  have orders := admitted_orders baseFactors pair lucasWitness accepted
  have sigUnit : IsUnit (signature : ZMod n) :=
    (orderOf_pos_iff.mp (by
      rw [orders.1]
      exact Nat.sub_pos_of_lt prime.one_lt)).isUnit
  have msgUnit : IsUnit (message : ZMod n) :=
    (orderOf_pos_iff.mp (by
      rw [orders.2]
      exact Nat.sub_pos_of_lt prime.one_lt)).isUnit
  have sigCoprime : signature.Coprime n :=
    (ZMod.isUnit_iff_coprime signature n).mp sigUnit
  have msgCoprime : message.Coprime n :=
    (ZMod.isUnit_iff_coprime message n).mp msgUnit
  let base : (ZMod n)ˣ := ZMod.unitOfCoprime signature sigCoprime
  let target : (ZMod n)ˣ := ZMod.unitOfCoprime message msgCoprime
  obtain ⟨exponent, power, _⟩ :=
    admitted_local_log baseFactors pair lucasWitness accepted
  have residueValue :
      ((signature : ZMod n) ^ exponent.val).val =
        powMod signature exponent.val n := by
    have nonzero : NeZero n := ⟨prime.ne_zero⟩
    rw [← Nat.cast_pow, ZMod.val_natCast, powMod_eq]
  have zmodPower : (message : ZMod n) =
      (signature : ZMod n) ^ exponent.val := by
    apply ZMod.val_injective
    rw [ZMod.val_natCast, residueValue]
    exact power.symm
  have baseOrder : orderOf base = n - 1 := by
    rw [← orderOf_units]
    simpa only [base, ZMod.coe_unitOfCoprime] using orders.1
  have targetPower : target = base ^ exponent.val := by
    apply Units.ext
    simpa only [target, base, ZMod.coe_unitOfCoprime,
      Units.val_pow_eq_pow_val] using zmodPower
  exact ⟨base, target, exponent, by simp [base], by simp [target],
    baseOrder, targetPower⟩

end Cryptopals.GeneratedRSA61UnitPower
