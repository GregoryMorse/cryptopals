import Fault66MaskedArray

set_option autoImplicit false

/-! The actual group-point walk inserts the current point and then advances
it once. Both paired and split masked arrays refine the already-proved
power-indexed table, including all hash collisions and duplicate points. -/
namespace Cryptopals.BoundedTableWalk

open Cryptopals.Fault66ArrayTable
open Cryptopals.Fault66MaskedArray

def arrayWalk {G : Type*} [Monoid G] [DecidableEq G] (bits : Nat) (hash : G → Nat) (base : G) :
    Nat → Nat → G → Entries G → G × Entries G
  | 0, _, point, entries => (point, entries)
  | fuel + 1, index, point, entries =>
      arrayWalk bits hash base fuel (index + 1) (point * base)
        (maskedArrayInsert bits entries (hash point) point index)

def splitWalk {G : Type*} [Monoid G] [DecidableEq G] (bits : Nat) (hash : G → Nat) (base : G) :
    Nat → Nat → G → SplitEntries G → G × SplitEntries G
  | 0, _, point, entries => (point, entries)
  | fuel + 1, index, point, entries =>
      splitWalk bits hash base fuel (index + 1) (point * base)
        (maskedSplitInsert bits entries (hash point) point index)

theorem array_walk_invariant {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (fuel index : Nat) :
    arrayWalk bits hash base fuel index (base ^ index) (maskedArrayBabyTable bits hash base index) =
      (base ^ (index + fuel), maskedArrayBabyTable bits hash base (index + fuel)) := by
  induction fuel generalizing index with
  | zero => simp only [arrayWalk, Nat.add_zero]
  | succ fuel ih =>
      have tableStep : maskedArrayInsert bits (maskedArrayBabyTable bits hash base index)
          (hash (base ^ index)) (base ^ index) index = maskedArrayBabyTable bits hash base (index + 1) := rfl
      simp only [arrayWalk, ← pow_succ, tableStep]
      simpa only [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using ih (index + 1)

theorem split_walk_invariant {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (fuel index : Nat) :
    splitWalk bits hash base fuel index (base ^ index) (maskedSplitBabyTable bits hash base index) =
      (base ^ (index + fuel), maskedSplitBabyTable bits hash base (index + fuel)) := by
  induction fuel generalizing index with
  | zero => simp only [splitWalk, Nat.add_zero]
  | succ fuel ih =>
      have tableStep : maskedSplitInsert bits (maskedSplitBabyTable bits hash base index)
          (hash (base ^ index)) (base ^ index) index = maskedSplitBabyTable bits hash base (index + 1) := rfl
      simp only [splitWalk, ← pow_succ, tableStep]
      simpa only [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using ih (index + 1)

theorem array_walk_initial {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (width : Nat) :
    arrayWalk bits hash base width 0 1 (Array.replicate (2 ^ bits) none) =
      (base ^ width, maskedArrayBabyTable bits hash base width) := by
  simpa only [pow_zero, Nat.zero_add, maskedArrayBabyTable] using array_walk_invariant bits hash base width 0

theorem split_walk_initial {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (width : Nat) :
    splitWalk bits hash base width 0 1 ⟨Array.replicate (2 ^ bits) none, Array.replicate (2 ^ bits) 0⟩ =
      (base ^ width, maskedSplitBabyTable bits hash base width) := by
  simpa only [pow_zero, Nat.zero_add, maskedSplitBabyTable] using split_walk_invariant bits hash base width 0

theorem array_walk_size {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (width : Nat) :
    (arrayWalk bits hash base width 0 1 (Array.replicate (2 ^ bits) none)).2.size = 2 ^ bits := by
  rw [array_walk_initial, masked_array_baby_table_refines]
  exact array_baby_table_size _ _ _ _

theorem split_walk_sizes {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (width : Nat) :
    let table := (splitWalk bits hash base width 0 1
      ⟨Array.replicate (2 ^ bits) none, Array.replicate (2 ^ bits) 0⟩).2
    table.keys.size = 2 ^ bits ∧ table.indices.size = 2 ^ bits := by
  dsimp only
  rw [split_walk_initial, masked_split_baby_table_refines]
  exact split_baby_table_sizes _ _ _ _

theorem array_walk_lookup {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base query : G) (width : Nat) (fits : 2 * width ≤ 2 ^ bits) :
    maskedArrayScan bits (arrayWalk bits hash base width 0 1 (Array.replicate (2 ^ bits) none)).2
      (hash query) query (2 ^ bits) 0 = Cryptopals.ExecutableBoundedLog.babyLookup base width query := by
  rw [array_walk_initial, masked_array_lookup_eq, masked_array_baby_table_refines]
  exact array_baby_lookup _ _ base width fits query

theorem split_walk_lookup {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base query : G) (width : Nat) (fits : 2 * width ≤ 2 ^ bits) :
    maskedSplitScan bits (splitWalk bits hash base width 0 1
      ⟨Array.replicate (2 ^ bits) none, Array.replicate (2 ^ bits) 0⟩).2
      (hash query) query (2 ^ bits) 0 = Cryptopals.ExecutableBoundedLog.babyLookup base width query := by
  rw [split_walk_initial, masked_split_lookup_eq, masked_split_baby_table_refines]
  exact split_baby_lookup _ _ base width fits query

def arraySearch {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper : Nat) : Option Nat :=
  let width := Nat.sqrt upper + 1
  let built := arrayWalk bits hash base width 0 1 (Array.replicate (2 ^ bits) none)
  Cryptopals.Fault66HostWalk.giantLoop
    (fun query => maskedArrayScan bits built.2 (hash query) query (2 ^ bits) 0)
    base target upper width built.1⁻¹ width 0 target

def splitSearch {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper : Nat) : Option Nat :=
  let width := Nat.sqrt upper + 1
  let built := splitWalk bits hash base width 0 1
    ⟨Array.replicate (2 ^ bits) none, Array.replicate (2 ^ bits) 0⟩
  Cryptopals.Fault66HostWalk.giantLoop
    (fun query => maskedSplitScan bits built.2 (hash query) query (2 ^ bits) 0)
    base target upper width built.1⁻¹ width 0 target

theorem array_search_eq {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper : Nat) :
    arraySearch bits hash base target upper = maskedArrayBoundedLog bits hash base target upper := by
  dsimp only [arraySearch, maskedArrayBoundedLog]
  rw [array_walk_initial]

theorem split_search_eq {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G) (upper : Nat) :
    splitSearch bits hash base target upper = maskedSplitBoundedLog bits hash base target upper := by
  dsimp only [splitSearch, maskedSplitBoundedLog]
  rw [split_walk_initial]

end Cryptopals.BoundedTableWalk
