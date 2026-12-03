import GeneratedRSA61UnitPower
import PrimitiveExponentCompatibility61

set_option autoImplicit false
set_option Elab.async false

/-! The selected local logarithms are odd because both source and
target have full even predecessor order. -/
namespace Cryptopals.GeneratedRSA61OddLogs

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61SelectedOrders
open GeneratedRSA61UnitPower
open ConcreteDuplicateRSA61Inputs (signature message)

theorem candidate_period_even (baseFactors : List Nat) (pair : Nat × Nat) :
    2 ∣ candidate baseFactors pair - 1 := by
  simp [candidate, List.prod_cons]

theorem admitted_unit_power_odd (baseFactors : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat)
    (accepted : admitted baseFactors pair lucasWitness = true) :
    ∃ (base target : (ZMod (candidate baseFactors pair))ˣ)
      (exponent : Fin (candidate baseFactors pair - 1)),
      (base : ZMod (candidate baseFactors pair)) = signature ∧
      (target : ZMod (candidate baseFactors pair)) = message ∧
      orderOf base = candidate baseFactors pair - 1 ∧
      orderOf target = candidate baseFactors pair - 1 ∧
      target = base ^ exponent.val ∧ exponent.val % 2 = 1 := by
  obtain ⟨base, target, exponent, baseValue, targetValue, baseOrder, targetPower⟩ :=
    admitted_unit_power baseFactors pair lucasWitness accepted
  have orders := admitted_orders baseFactors pair lucasWitness accepted
  have targetOrder : orderOf target = candidate baseFactors pair - 1 := by
    rw [← orderOf_units]
    simpa only [targetValue] using orders.2
  have prime := admitted_prime baseFactors pair lucasWitness accepted
  have odd := PrimitiveExponentCompatibility61.exponent_odd
    base target (candidate baseFactors pair - 1) exponent.val
    (Nat.sub_pos_of_lt prime.one_lt)
    (candidate_period_even baseFactors pair) baseOrder targetOrder targetPower
  exact ⟨base, target, exponent, baseValue, targetValue,
    baseOrder, targetOrder, targetPower, odd⟩

end Cryptopals.GeneratedRSA61OddLogs
