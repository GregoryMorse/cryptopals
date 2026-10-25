import BoundedProbeCounts
import BoundedGroupSearch

set_option autoImplicit false

/-! Worst-case slot probes for the actual baby/giant walks. Each bounded
linear probe is counted, including its terminal slot; no average-case hash
model or omission of exhaustion is used. -/
namespace Cryptopals.BoundedWalkCounts

open Cryptopals.Fault66ProbeMap
open Cryptopals.Fault66ArrayTable
open Cryptopals.Fault66MaskedArray
open Cryptopals.BoundedTableWalk
open Cryptopals.BoundedProbeCounts

def babyProbes {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) : Nat → Nat
  | 0 => 0
  | index + 1 => babyProbes bits hash base index +
      (insertCount (2 ^ bits)
        (sourceBabyTable (2 ^ bits) (fun item => (hash item : ZMod (2 ^ bits))) base index)
        (fun item => (hash item : ZMod (2 ^ bits))) (base ^ index) (2 ^ bits) 0).2

theorem baby_probe_bound {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (width : Nat) :
    babyProbes bits hash base width ≤ width * 2 ^ bits := by
  induction width with
  | zero => simp [babyProbes]
  | succ index ih =>
      have bound := insert_probe_bound (2 ^ bits)
        (sourceBabyTable (2 ^ bits) (fun item => (hash item : ZMod (2 ^ bits))) base index)
        (fun item => (hash item : ZMod (2 ^ bits))) (base ^ index) (2 ^ bits) 0
      rw [babyProbes, Nat.succ_mul]
      omega

theorem counted_array_insertion {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (index : Nat) :
    insertCount (2 ^ bits)
      (slotsOfArray (2 ^ bits) (arrayWalk bits hash base index 0 1 (Array.replicate (2 ^ bits) none)).2)
      (fun item => (hash item : ZMod (2 ^ bits))) (base ^ index) (2 ^ bits) 0 =
    insertCount (2 ^ bits)
      (sourceBabyTable (2 ^ bits) (fun item => (hash item : ZMod (2 ^ bits))) base index)
      (fun item => (hash item : ZMod (2 ^ bits))) (base ^ index) (2 ^ bits) 0 := by
  rw [array_walk_initial, Cryptopals.BoundedTableInsertion.masked_array_table_slots]

theorem counted_split_insertion {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (index : Nat) :
    insertCount (2 ^ bits)
      (slotsOfSplit (2 ^ bits) (splitWalk bits hash base index 0 1
        ⟨Array.replicate (2 ^ bits) none, Array.replicate (2 ^ bits) 0⟩).2)
      (fun item => (hash item : ZMod (2 ^ bits))) (base ^ index) (2 ^ bits) 0 =
    insertCount (2 ^ bits)
      (sourceBabyTable (2 ^ bits) (fun item => (hash item : ZMod (2 ^ bits))) base index)
      (fun item => (hash item : ZMod (2 ^ bits))) (base ^ index) (2 ^ bits) 0 := by
  rw [split_walk_initial, Cryptopals.BoundedTableInsertion.masked_split_table_slots]

theorem counted_array_lookup {K : Type*} [DecidableEq K]
    (bits : Nat) (array : Entries K) (hash : K → Nat) (key : K) :
    (lookupCount (2 ^ bits) (slotsOfArray (2 ^ bits) array)
      (fun item => (hash item : ZMod (2 ^ bits))) key (2 ^ bits) 0).1 =
        maskedArrayScan bits array (hash key) key (2 ^ bits) 0 := by
  rw [lookup_count_result, masked_array_lookup_eq]
  rfl

theorem counted_split_lookup {K : Type*} [DecidableEq K]
    (bits : Nat) (table : SplitEntries K) (hash : K → Nat) (key : K) :
    (lookupCount (2 ^ bits) (slotsOfSplit (2 ^ bits) table)
      (fun item => (hash item : ZMod (2 ^ bits))) key (2 ^ bits) 0).1 =
        maskedSplitScan bits table (hash key) key (2 ^ bits) 0 := by
  rw [lookup_count_result, masked_split_lookup_eq]
  rfl

structure Count where
  answer : Option Nat
  probes : Nat
  giants : Nat

def giantCount {G : Type*} [CommGroup G] [DecidableEq G]
    (lookup : G → Option Nat × Nat) (base target : G)
    (upper width : Nat) (stride : G) : Nat → Nat → G → Count
  | 0, _, _ => ⟨none, 0, 0⟩
  | fuel + 1, index, point =>
      let read := lookup point
      let accepted := match read.1 with
        | none => none
        | some baby =>
          let candidate := index * width + baby
          if candidate ≤ upper ∧ base ^ candidate = target then some candidate else none
      match accepted with
      | some answer => ⟨some answer, read.2, 1⟩
      | none =>
        let later := giantCount lookup base target upper width stride fuel (index + 1) (point * stride)
        ⟨later.answer, read.2 + later.probes, later.giants + 1⟩

theorem giant_count_result {G : Type*} [CommGroup G] [DecidableEq G]
    (lookup : G → Option Nat × Nat) (entries : G → Option Nat) (base target : G)
    (upper width : Nat) (stride : G) (fuel index : Nat) (point : G)
    (same : ∀ query, (lookup query).1 = entries query) :
    (giantCount lookup base target upper width stride fuel index point).answer =
      Cryptopals.Fault66HostWalk.giantLoop entries base target upper width stride fuel index point := by
  induction fuel generalizing index point with
  | zero => rfl
  | succ fuel ih =>
      simp only [giantCount, Cryptopals.Fault66HostWalk.giantLoop,
        Cryptopals.Fault66HostWalk.checkGiantPoint, same point]
      cases found : entries point with
      | none => simpa only [found] using ih (index + 1) (point * stride)
      | some baby =>
          by_cases accepted : index * width + baby ≤ upper ∧ base ^ (index * width + baby) = target
          · simp only [ite_eq_left accepted]
          · simpa only [ite_eq_right accepted] using ih (index + 1) (point * stride)

theorem giant_count_bounds {G : Type*} [CommGroup G] [DecidableEq G]
    (lookup : G → Option Nat × Nat) (base target : G)
    (upper width : Nat) (stride : G) (fuel index : Nat) (point : G) (capacity : Nat)
    (bound : ∀ query, (lookup query).2 ≤ capacity) :
    (giantCount lookup base target upper width stride fuel index point).probes ≤ fuel * capacity ∧
      (giantCount lookup base target upper width stride fuel index point).giants ≤ fuel := by
  induction fuel generalizing index point with
  | zero => simp [giantCount]
  | succ fuel ih =>
      have read := bound point
      have later := ih (index + 1) (point * stride)
      dsimp only [giantCount]
      split
      · dsimp only
        rw [Nat.succ_mul]
        constructor <;> omega
      · dsimp only
        rw [Nat.succ_mul]
        constructor <;> omega

theorem combined_probe_bound {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G)
    (lookup : G → Option Nat × Nat) (upper width : Nat) (stride : G)
    (bound : ∀ query, (lookup query).2 ≤ 2 ^ bits) :
    babyProbes bits hash base width + (giantCount lookup base target upper width stride width 0 target).probes ≤
      2 * width * 2 ^ bits := by
  have babies := baby_probe_bound bits hash base width
  have giants := (giant_count_bounds lookup base target upper width stride width 0 target (2 ^ bits) bound).1
  nlinarith

end Cryptopals.BoundedWalkCounts
