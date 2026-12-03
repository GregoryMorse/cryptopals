import FactoredPowerReconstruction
import RSA61FindWork

set_option autoImplicit false
set_option Elab.async false

/-! Independent manual projected-log route: a finite first-match power
scan over each small factor. The existing baby/giant table route remains
available; this route makes a deterministic work bound transparent. -/
namespace Cryptopals.RSA61DirectLocalLog

open ExecutableBoundedLog
open RSA61FindWork

variable {G : Type*} [CommGroup G] [DecidableEq G]

def directLocal (base target : G) (period factor : Nat) : Option Nat :=
  if 0 < factor then
    babyLookup (base ^ (period / factor)) factor
      (target ^ (period / factor))
  else none

theorem direct_local_recovers (base target : G)
    (period factor exponent : Nat)
    (periodPositive : 0 < period) (factorPositive : 0 < factor)
    (exactOrder : orderOf base = period) (divides : factor ∣ period)
    (targetValue : target = base ^ exponent) :
    directLocal base target period factor = some (exponent % factor) := by
  have projectedOrder := FactoredGroupOrder.projected_order base period factor
    periodPositive exactOrder divides
  have projectedTarget : target ^ (period / factor) =
      (base ^ (period / factor)) ^ (exponent % factor) := by
    rw [targetValue, pow_right_comm]
    have periodic := pow_mod_orderOf (base ^ (period / factor)) exponent
    rw [projectedOrder] at periodic
    exact periodic.symm
  have within : exponent % factor < factor := Nat.mod_lt _ factorPositive
  obtain ⟨found, lookup, _, foundValue⟩ :=
    baby_lookup_complete_min (base ^ (period / factor))
      (target ^ (period / factor)) factor (exponent % factor)
      within projectedTarget.symm
  have foundWithin : found < factor :=
    (baby_lookup_sound (base ^ (period / factor))
      (target ^ (period / factor)) factor found lookup).1
  have same : found = exponent % factor := by
    apply pow_injOn_Iio_orderOf
      (by rw [projectedOrder]; exact foundWithin)
      (by rw [projectedOrder]; exact within)
    change (base ^ (period / factor)) ^ found =
      (base ^ (period / factor)) ^ (exponent % factor)
    exact foundValue.trans projectedTarget
  rw [directLocal, ite_eq_left factorPositive]
  simpa only [same] using lookup

def directLocalCounted (base target : G) (period factor : Nat) :
    Option Nat × Nat :=
  if 0 < factor then
    findCounted
      (fun index => (decide ((base ^ (period / factor)) ^ index =
        target ^ (period / factor)), 1)) (List.range factor)
  else (none, 0)

theorem direct_counted_value (base target : G) (period factor : Nat) :
    (directLocalCounted base target period factor).1 =
      directLocal base target period factor := by
  by_cases positive : 0 < factor
  · simp only [directLocalCounted, directLocal, ite_eq_left positive,
      find_counted_value, babyLookup]
  · simp only [directLocalCounted, directLocal, ite_eq_right positive]

theorem direct_counted_work_le (base target : G) (period factor : Nat) :
    (directLocalCounted base target period factor).2 ≤ factor := by
  by_cases positive : 0 < factor
  · simp only [directLocalCounted, ite_eq_left positive]
    have work := find_counted_work_le
      (fun index => (decide ((base ^ (period / factor)) ^ index =
        target ^ (period / factor)), 1)) (List.range factor) 1
      (by intro index inside; omega)
    simpa only [List.length_range, Nat.mul_one] using work
  · simp only [directLocalCounted, ite_eq_right positive]
    omega

end Cryptopals.RSA61DirectLocalLog
