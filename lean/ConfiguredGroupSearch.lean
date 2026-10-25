import BoundedGroupSearch
import BoundedTableCapacity
import BoundedWalkCounts

set_option autoImplicit false

/-! Complete bounded search with the source's manual integer square root,
doubling constructor and actual allocation sizes. Capacity is computed,
not supplied as a correctness hypothesis. This is deterministic group
mathematics; no oracle, hash distribution or runtime assumption is used. -/
namespace Cryptopals.ConfiguredGroupSearch

open Cryptopals.BoundedTableWalk
open Cryptopals.BoundedTableCapacity
open Cryptopals.Fault66MaskedArray
open Cryptopals.ExecutableBoundedLog

def python {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) : Option Nat :=
  if target = 1 then some 0 else
    let width := (Cryptopals.ManualIntegerSquareRoot.manual upper).1 + 1
    let config := constructor width
    let built := arrayWalk config.2 hash base width 0 1 (Array.replicate config.1 none)
    Cryptopals.Fault66HostWalk.giantLoop
      (fun query => maskedArrayScan config.2 built.2 (hash query) query config.1 0)
      base target upper width built.1⁻¹ width 0 target

def csharp {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) : Option Nat :=
  if target = 1 then some 0 else
    let width := (Cryptopals.ManualIntegerSquareRoot.manual upper).1 + 1
    let config := constructor width
    let built := splitWalk config.2 hash base width 0 1
      ⟨Array.replicate config.1 none, Array.replicate config.1 0⟩
    Cryptopals.Fault66HostWalk.giantLoop
      (fun query => maskedSplitScan config.2 built.2 (hash query) query config.1 0)
      base target upper width built.1⁻¹ width 0 target

theorem python_configured {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) :
    python hash base target upper = Cryptopals.BoundedGroupSearch.python (bits upper) hash base target upper := by
  unfold python Cryptopals.BoundedGroupSearch.python arraySearch
  rw [Cryptopals.ManualIntegerSquareRoot.manual_exact]
  dsimp only
  rw [(constructor_spec (Nat.sqrt upper + 1)).2.1]
  rfl

theorem csharp_configured {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) :
    csharp hash base target upper = Cryptopals.BoundedGroupSearch.csharp (bits upper) hash base target upper := by
  unfold csharp Cryptopals.BoundedGroupSearch.csharp splitSearch
  rw [Cryptopals.ManualIntegerSquareRoot.manual_exact]
  dsimp only
  rw [(constructor_spec (Nat.sqrt upper + 1)).2.1]
  rfl

theorem python_reference {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) :
    python hash base target upper = boundedLog base target upper := by
  rw [python_configured]
  exact Cryptopals.BoundedGroupSearch.python_reference _ hash base target upper (configured_fits upper)

theorem csharp_reference {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) :
    csharp hash base target upper = boundedLog base target upper := by
  rw [csharp_configured]
  exact Cryptopals.BoundedGroupSearch.csharp_reference _ hash base target upper (configured_fits upper)

theorem variants_agree {G : Type*} [CommGroup G] [DecidableEq G]
    (leftHash rightHash : G → Nat) (base target : G) (upper : Nat) :
    python leftHash base target upper = csharp rightHash base target upper :=
  (python_reference leftHash base target upper).trans (csharp_reference rightHash base target upper).symm

theorem python_sound {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper answer : Nat)
    (found : python hash base target upper = some answer) : answer ≤ upper ∧ base ^ answer = target :=
  bounded_log_sound base target upper answer ((python_reference hash base target upper).symm.trans found)

theorem csharp_sound {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper answer : Nat)
    (found : csharp hash base target upper = some answer) : answer ≤ upper ∧ base ^ answer = target :=
  bounded_log_sound base target upper answer ((csharp_reference hash base target upper).symm.trans found)

theorem python_none_iff {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) :
    python hash base target upper = none ↔ ¬∃ exponent ≤ upper, base ^ exponent = target := by
  rw [python_reference]
  exact Cryptopals.BoundedGroupSearch.reference_none_iff base target upper

theorem csharp_none_iff {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) :
    csharp hash base target upper = none ↔ ¬∃ exponent ≤ upper, base ^ exponent = target := by
  rw [csharp_reference]
  exact Cryptopals.BoundedGroupSearch.reference_none_iff base target upper

theorem python_complete {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper exponent : Nat)
    (within : exponent ≤ upper) (equation : target = base ^ exponent) :
    ∃ answer, python hash base target upper = some answer ∧ answer ≤ upper ∧ base ^ answer = target := by
  rw [python_reference]
  exact bounded_log_complete base target exponent upper within equation

theorem csharp_complete {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper exponent : Nat)
    (within : exponent ≤ upper) (equation : target = base ^ exponent) :
    ∃ answer, csharp hash base target upper = some answer ∧ answer ≤ upper ∧ base ^ answer = target := by
  rw [csharp_reference]
  exact bounded_log_complete base target exponent upper within equation

theorem python_exact {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper exponent : Nat)
    (within : exponent ≤ upper) (equation : target = base ^ exponent) (orderBound : upper < orderOf base) :
    python hash base target upper = some exponent := by
  rw [python_reference]
  exact bounded_log_recovers_exponent base target exponent upper within equation orderBound

theorem csharp_exact {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper exponent : Nat)
    (within : exponent ≤ upper) (equation : target = base ^ exponent) (orderBound : upper < orderOf base) :
    csharp hash base target upper = some exponent := by
  rw [csharp_reference]
  exact bounded_log_recovers_exponent base target exponent upper within equation orderBound

theorem source_32_bit_bounds (upper : Nat) (within : upper ≤ 2 ^ 32 - 1) :
    let width := (Cryptopals.ManualIntegerSquareRoot.manual upper).1 + 1
    width ≤ 65536 ∧ (constructor width).1 ≤ 131072 ∧ (constructor width).2 ≤ 17 ∧
      (constructor width).1 < 2 ^ 31 := by
  dsimp only
  rw [Cryptopals.ManualIntegerSquareRoot.manual_exact]
  have widthBound := at_most_32_bit_width upper within
  have capBound := at_most_32_bit_capacity upper within
  have bitsBound := at_most_32_bit_growth upper within
  have capacity := (constructor_spec (Nat.sqrt upper + 1)).2.1
  change (constructor (Nat.sqrt upper + 1)).2 ≤ 17 at bitsBound
  change 2 ^ (constructor (Nat.sqrt upper + 1)).2 ≤ 131072 at capBound
  exact ⟨widthBound, capacity.trans_le capBound, bitsBound, by omega⟩

end Cryptopals.ConfiguredGroupSearch
