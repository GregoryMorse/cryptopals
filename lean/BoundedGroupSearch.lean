import BoundedTableWalk
import BoundedSearchBudget

set_option autoImplicit false

/-! Complete source-walk result, failure iff outside the bounded group
interval, first-insert duplicates, identity shortcut and both array
representations. Hashes are arbitrary; correctness assumes no hash law. -/
namespace Cryptopals.BoundedGroupSearch

open Cryptopals.BoundedTableWalk
open Cryptopals.ExecutableBoundedLog
open Cryptopals.IncrementalBabyTable

theorem array_eq_reference {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits) :
    arraySearch bits hash base target upper = boundedLog base target upper := by
  rw [array_search_eq, Cryptopals.Fault66MaskedArray.masked_array_bounded_eq,
    Cryptopals.Fault66ArrayTable.array_bounded_eq_probe,
    Cryptopals.Fault66ProbeWalk.probe_bounded_eq_source _ _ base target upper fits,
    Cryptopals.Fault66HostWalk.source_bounded_log_eq_table, table_bounded_log_eq]

theorem split_eq_reference {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits) :
    splitSearch bits hash base target upper = boundedLog base target upper := by
  rw [split_search_eq, Cryptopals.Fault66MaskedArray.masked_split_bounded_eq,
    Cryptopals.Fault66ArrayTable.split_bounded_eq_probe,
    Cryptopals.Fault66ProbeWalk.probe_bounded_eq_source _ _ base target upper fits,
    Cryptopals.Fault66HostWalk.source_bounded_log_eq_table, table_bounded_log_eq]

theorem reference_identity {G : Type*} [CommGroup G] [DecidableEq G] (base : G) (upper : Nat) :
    boundedLog base 1 upper = some 0 := by
  obtain ⟨chosen, found, least, _⟩ := baby_lookup_complete_min base 1 (Nat.sqrt upper + 1) 0
    (by omega) (by simp)
  have zero : chosen = 0 := by omega
  rw [zero] at found
  simp [boundedLog, List.range_eq_range', List.range'_succ, giantStep, found]

def python {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper : Nat) : Option Nat :=
  if target = 1 then some 0 else arraySearch bits hash base target upper

def csharp {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper : Nat) : Option Nat :=
  if target = 1 then some 0 else splitSearch bits hash base target upper

theorem python_reference {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits) : python bits hash base target upper = boundedLog base target upper := by
  unfold python
  split
  next identity => rw [identity, reference_identity]
  · exact array_eq_reference bits hash base target upper fits

theorem csharp_reference {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits) : csharp bits hash base target upper = boundedLog base target upper := by
  unfold csharp
  split
  next identity => rw [identity, reference_identity]
  · exact split_eq_reference bits hash base target upper fits

theorem variants_agree {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (leftHash rightHash : G → Nat) (base target : G) (upper : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits) :
    python bits leftHash base target upper = csharp bits rightHash base target upper :=
  (python_reference bits leftHash base target upper fits).trans
    (csharp_reference bits rightHash base target upper fits).symm

theorem reference_none_iff {G : Type*} [CommGroup G] [DecidableEq G] (base target : G) (upper : Nat) :
    boundedLog base target upper = none ↔ ¬∃ exponent ≤ upper, base ^ exponent = target := by
  constructor
  · rintro absent ⟨exponent, within, equation⟩
    obtain ⟨answer, found, _⟩ := bounded_log_complete base target exponent upper within equation.symm
    rw [absent] at found
    cases found
  · intro impossible
    cases found : boundedLog base target upper with
    | none => rfl
    | some answer => exact (impossible ⟨answer, bounded_log_sound base target upper answer found⟩).elim

theorem python_none_iff {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits) :
    python bits hash base target upper = none ↔ ¬∃ exponent ≤ upper, base ^ exponent = target := by
  rw [python_reference bits hash base target upper fits]
  exact reference_none_iff base target upper

theorem csharp_none_iff {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits) :
    csharp bits hash base target upper = none ↔ ¬∃ exponent ≤ upper, base ^ exponent = target := by
  rw [csharp_reference bits hash base target upper fits]
  exact reference_none_iff base target upper

theorem python_sound {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper answer : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits)
    (found : python bits hash base target upper = some answer) : answer ≤ upper ∧ base ^ answer = target :=
  bounded_log_sound base target upper answer ((python_reference bits hash base target upper fits).symm.trans found)

theorem csharp_sound {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper answer : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits)
    (found : csharp bits hash base target upper = some answer) : answer ≤ upper ∧ base ^ answer = target :=
  bounded_log_sound base target upper answer ((csharp_reference bits hash base target upper fits).symm.trans found)

theorem python_complete {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper exponent : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits)
    (within : exponent ≤ upper) (equation : target = base ^ exponent) :
    ∃ answer, python bits hash base target upper = some answer ∧ answer ≤ upper ∧ base ^ answer = target := by
  rw [python_reference bits hash base target upper fits]
  exact bounded_log_complete base target exponent upper within equation

theorem csharp_complete {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper exponent : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits)
    (within : exponent ≤ upper) (equation : target = base ^ exponent) :
    ∃ answer, csharp bits hash base target upper = some answer ∧ answer ≤ upper ∧ base ^ answer = target := by
  rw [csharp_reference bits hash base target upper fits]
  exact bounded_log_complete base target exponent upper within equation

theorem python_exact {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper exponent : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits) (within : exponent ≤ upper)
    (equation : target = base ^ exponent) (orderBound : upper < orderOf base) :
    python bits hash base target upper = some exponent := by
  rw [python_reference bits hash base target upper fits]
  exact bounded_log_recovers_exponent base target exponent upper within equation orderBound

theorem csharp_exact {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper exponent : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits) (within : exponent ≤ upper)
    (equation : target = base ^ exponent) (orderBound : upper < orderOf base) :
    csharp bits hash base target upper = some exponent := by
  rw [csharp_reference bits hash base target upper fits]
  exact bounded_log_recovers_exponent base target exponent upper within equation orderBound

end Cryptopals.BoundedGroupSearch
