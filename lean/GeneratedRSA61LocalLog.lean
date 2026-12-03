import GeneratedRSA61SelectedOrders
import LucasPowerUnique61

set_option autoImplicit false
set_option Elab.async false

/-! Every selected prime admits a unique canonical logarithm of the
existing message to the existing signature. This is existence and uniqueness;
the counted projected-search/CRT computation is a separate join. -/
namespace Cryptopals.GeneratedRSA61LocalLog

open GeneratedRSA61Search
open GeneratedRSA61SearchAdmission
open GeneratedRSA61SelectedOrders
open ConcreteDuplicateRSA61Inputs (signature message)
open ModularArithmetic

theorem admitted_local_log (base : List Nat) (pair : Nat × Nat)
    (lucasWitness : Nat) (accepted : admitted base pair lucasWitness = true) :
    ∃! exponent : Fin (candidate base pair - 1),
      powMod signature exponent.val (candidate base pair) =
        message % (candidate base pair) := by
  have prime := admitted_prime base pair lucasWitness accepted
  have orders := admitted_orders base pair lucasWitness accepted
  have positive : 0 < message % candidate base pair := by
    have bound := (LucasPowerUnique61.nonzero_power_bounds
      (candidate base pair) message 1 prime orders.2).1
    simpa only [powMod_eq, pow_one] using bound
  exact LucasPowerUnique61.canonical_power_unique
    (candidate base pair) signature (message % candidate base pair)
    prime orders.1 positive (Nat.mod_lt _ prime.pos)

theorem both_selected_logs_exist :
    (∃ pair : Nat × Nat, ∃ exponent : Fin (candidate baseP pair - 1),
      firstP = some pair ∧
      powMod signature exponent.val (candidate baseP pair) =
        message % (candidate baseP pair)) ∧
    (∃ pair : Nat × Nat, ∃ exponent : Fin (candidate baseQ pair - 1),
      firstQ = some pair ∧
      powMod signature exponent.val (candidate baseQ pair) =
        message % (candidate baseQ pair)) := by
  constructor
  · obtain ⟨pair, found⟩ := Option.isSome_iff_exists.mp firstP_isSome
    obtain ⟨exponent, power, _⟩ :=
      admitted_local_log baseP pair 5 (firstP_sound pair found)
    exact ⟨pair, exponent, found, power⟩
  · obtain ⟨pair, found⟩ := Option.isSome_iff_exists.mp firstQ_isSome
    obtain ⟨exponent, power, _⟩ :=
      admitted_local_log baseQ pair 2 (firstQ_sound pair found)
    exact ⟨pair, exponent, found, power⟩

end Cryptopals.GeneratedRSA61LocalLog
