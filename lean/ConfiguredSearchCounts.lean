import ConfiguredGroupSearch

set_option autoImplicit false

/-! Counted configured searches. The count measures examined table slots,
not field operations, scalar multiplication or native time. All collisions,
duplicates and terminal probes are included. -/
namespace Cryptopals.ConfiguredSearchCounts

open Cryptopals.BoundedTableWalk
open Cryptopals.BoundedTableCapacity
open Cryptopals.BoundedWalkCounts
open Cryptopals.BoundedProbeCounts
open Cryptopals.Fault66ArrayTable

def arrayCount {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) : Count :=
  if target = 1 then ⟨some 0, 0, 0⟩ else
    let width := Nat.sqrt upper + 1
    let k := bits upper
    let built := arrayWalk k hash base width 0 1 (Array.replicate (2 ^ k) none)
    let result := giantCount
      (fun query => lookupCount (2 ^ k) (slotsOfArray (2 ^ k) built.2)
        (fun item => (hash item : ZMod (2 ^ k))) query (2 ^ k) 0)
      base target upper width built.1⁻¹ width 0 target
    ⟨result.answer, babyProbes k hash base width + result.probes, result.giants⟩

def splitCount {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) : Count :=
  if target = 1 then ⟨some 0, 0, 0⟩ else
    let width := Nat.sqrt upper + 1
    let k := bits upper
    let built := splitWalk k hash base width 0 1
      ⟨Array.replicate (2 ^ k) none, Array.replicate (2 ^ k) 0⟩
    let result := giantCount
      (fun query => lookupCount (2 ^ k) (slotsOfSplit (2 ^ k) built.2)
        (fun item => (hash item : ZMod (2 ^ k))) query (2 ^ k) 0)
      base target upper width built.1⁻¹ width 0 target
    ⟨result.answer, babyProbes k hash base width + result.probes, result.giants⟩

theorem array_result {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) :
    (arrayCount hash base target upper).answer = Cryptopals.ConfiguredGroupSearch.python hash base target upper := by
  rw [Cryptopals.ConfiguredGroupSearch.python_configured]
  unfold arrayCount Cryptopals.BoundedGroupSearch.python arraySearch
  split
  · rfl
  · dsimp only
    apply giant_count_result
    intro query
    exact counted_array_lookup _ _ hash query

theorem split_result {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) :
    (splitCount hash base target upper).answer = Cryptopals.ConfiguredGroupSearch.csharp hash base target upper := by
  rw [Cryptopals.ConfiguredGroupSearch.csharp_configured]
  unfold splitCount Cryptopals.BoundedGroupSearch.csharp splitSearch
  split
  · rfl
  · dsimp only
    apply giant_count_result
    intro query
    exact counted_split_lookup _ _ hash query

theorem array_probe_bound {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) :
    (arrayCount hash base target upper).probes ≤ 2 * (Nat.sqrt upper + 1) * 2 ^ bits upper := by
  unfold arrayCount
  split
  · dsimp only; omega
  · dsimp only
    apply combined_probe_bound
    intro query
    exact lookup_probe_bound _ _ _ query _ _

theorem split_probe_bound {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) :
    (splitCount hash base target upper).probes ≤ 2 * (Nat.sqrt upper + 1) * 2 ^ bits upper := by
  unfold splitCount
  split
  · dsimp only; omega
  · dsimp only
    apply combined_probe_bound
    intro query
    exact lookup_probe_bound _ _ _ query _ _

theorem source_worst_case (upper : Nat) :
    2 * (Nat.sqrt upper + 1) * 2 ^ bits upper < 8 * (Nat.sqrt upper + 1) ^ 2 := by
  have bound := capacity_lt_four_width (Nat.sqrt upper + 1) (by omega)
  rw [(constructor_spec (Nat.sqrt upper + 1)).2.1] at bound
  change 2 ^ bits upper < 4 * (Nat.sqrt upper + 1) at bound
  nlinarith

theorem array_32_bit_probe_bound {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) (within : upper ≤ 2 ^ 32 - 1) :
    (arrayCount hash base target upper).probes ≤ 17179869184 := by
  have count := array_probe_bound hash base target upper
  have width := at_most_32_bit_width upper within
  have cap := at_most_32_bit_capacity upper within
  calc
    _ ≤ 2 * (Nat.sqrt upper + 1) * 2 ^ bits upper := count
    _ ≤ 2 * 65536 * 131072 := Nat.mul_le_mul (Nat.mul_le_mul_left 2 width) cap
    _ = _ := by decide

theorem split_32_bit_probe_bound {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) (within : upper ≤ 2 ^ 32 - 1) :
    (splitCount hash base target upper).probes ≤ 17179869184 := by
  have count := split_probe_bound hash base target upper
  have width := at_most_32_bit_width upper within
  have cap := at_most_32_bit_capacity upper within
  calc
    _ ≤ 2 * (Nat.sqrt upper + 1) * 2 ^ bits upper := count
    _ ≤ 2 * 65536 * 131072 := Nat.mul_le_mul (Nat.mul_le_mul_left 2 width) cap
    _ = _ := by decide

end Cryptopals.ConfiguredSearchCounts
