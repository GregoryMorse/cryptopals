import BoundedTableWalk

set_option autoImplicit false

/-! The explicit overflow branches are unreachable while constructing the
half-full table, without assuming distinct points or a collision-free hash. -/
namespace Cryptopals.BoundedTableInsertion

open Cryptopals.Fault66ProbeMap
open Cryptopals.Fault66ArrayTable
open Cryptopals.Fault66MaskedArray

theorem insertion_search_exists {K : Type*} [DecidableEq K]
    (capacity : Nat) [NeZero capacity] (slots : Slots K capacity)
    (hash : K → ZMod capacity) (key : K)
    (valid : WellFormed capacity slots hash) (room : (occupied capacity slots).card < capacity) :
    ∃ answer, insertSearch capacity slots hash key capacity 0 = some answer := by
  cases found : lookup capacity slots hash key with
  | some previous => exact ⟨.inl previous, insert_search_of_lookup capacity slots hash key capacity 0 previous found⟩
  | none =>
      obtain ⟨step, within, empty, earlier⟩ := first_empty_witness capacity slots hash key valid found room
      refine ⟨.inr step, ?_⟩
      simpa only [Nat.zero_add] using insert_search_of_first_empty capacity slots hash key capacity 0 step
        within (by simpa only [Nat.cast_zero, zero_add] using empty)
        (by intro index before; simpa only [Nat.cast_zero, zero_add] using earlier index before)

theorem source_baby_insertion_exists {G : Type*} [Monoid G] [DecidableEq G]
    (capacity : Nat) [NeZero capacity] (hash : G → ZMod capacity) (base : G)
    (width index : Nat) (fits : 2 * width ≤ capacity) (before : index < width) :
    ∃ answer, insertSearch capacity (sourceBabyTable capacity hash base index) hash (base ^ index)
      capacity 0 = some answer := by
  have invariant := source_baby_table_refines capacity hash base width index fits before.le
  exact insertion_search_exists capacity _ hash _ invariant.1 (by have := invariant.2.2; omega)

theorem array_search_actual_hash {K : Type*} [DecidableEq K] (bits : Nat)
    (array : Entries K) (hash : K → Nat) (key : K) (size : array.size = 2 ^ bits) :
    maskedArrayInsertSearch bits array (hash key) key (2 ^ bits) 0 =
      insertSearch (2 ^ bits) (slotsOfArray (2 ^ bits) array)
        (fun item => (hash item : ZMod (2 ^ bits))) key (2 ^ bits) 0 := by
  rw [masked_array_insert_search_eq bits array (hash key) key (2 ^ bits) 0 size]
  exact insert_search_hash_congr _ _ _ _ key _ _ rfl

theorem split_search_actual_hash {K : Type*} [DecidableEq K] (bits : Nat)
    (table : SplitEntries K) (hash : K → Nat) (key : K) (size : table.keys.size = 2 ^ bits) :
    maskedSplitInsertSearch bits table (hash key) key (2 ^ bits) 0 =
      insertSearch (2 ^ bits) (slotsOfSplit (2 ^ bits) table)
        (fun item => (hash item : ZMod (2 ^ bits))) key (2 ^ bits) 0 := by
  rw [masked_split_insert_search_eq bits table (hash key) key (2 ^ bits) 0 size]
  exact insert_search_hash_congr _ _ _ _ key _ _ rfl

theorem masked_array_table_slots {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (index : Nat) :
    slotsOfArray (2 ^ bits) (maskedArrayBabyTable bits hash base index) =
      sourceBabyTable (2 ^ bits) (fun item => (hash item : ZMod (2 ^ bits))) base index := by
  rw [masked_array_baby_table_refines, array_baby_table_refines]

theorem masked_split_table_slots {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (index : Nat) :
    slotsOfSplit (2 ^ bits) (maskedSplitBabyTable bits hash base index) =
      sourceBabyTable (2 ^ bits) (fun item => (hash item : ZMod (2 ^ bits))) base index := by
  rw [masked_split_baby_table_refines, split_baby_table_refines]

theorem array_table_no_overflow {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (width index : Nat)
    (fits : 2 * width ≤ 2 ^ bits) (before : index < width) :
    ∃ answer, maskedArrayInsertSearch bits (maskedArrayBabyTable bits hash base index)
      (hash (base ^ index)) (base ^ index) (2 ^ bits) 0 = some answer := by
  rw [array_search_actual_hash _ _ hash _ (by
    rw [masked_array_baby_table_refines]; exact array_baby_table_size _ _ _ _), masked_array_table_slots]
  exact source_baby_insertion_exists _ _ base width index fits before

theorem split_table_no_overflow {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (width index : Nat)
    (fits : 2 * width ≤ 2 ^ bits) (before : index < width) :
    ∃ answer, maskedSplitInsertSearch bits (maskedSplitBabyTable bits hash base index)
      (hash (base ^ index)) (base ^ index) (2 ^ bits) 0 = some answer := by
  rw [split_search_actual_hash _ _ hash _ (by
    rw [masked_split_baby_table_refines]; exact (split_baby_table_sizes _ _ _ _).1), masked_split_table_slots]
  exact source_baby_insertion_exists _ _ base width index fits before

theorem array_walk_no_overflow {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (width index : Nat)
    (fits : 2 * width ≤ 2 ^ bits) (before : index < width) :
    ∃ answer, maskedArrayInsertSearch bits
      (Cryptopals.BoundedTableWalk.arrayWalk bits hash base index 0 1 (Array.replicate (2 ^ bits) none)).2
      (hash (base ^ index)) (base ^ index) (2 ^ bits) 0 = some answer := by
  rw [Cryptopals.BoundedTableWalk.array_walk_initial]
  exact array_table_no_overflow bits hash base width index fits before

theorem split_walk_no_overflow {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) (width index : Nat)
    (fits : 2 * width ≤ 2 ^ bits) (before : index < width) :
    ∃ answer, maskedSplitInsertSearch bits
      (Cryptopals.BoundedTableWalk.splitWalk bits hash base index 0 1
        ⟨Array.replicate (2 ^ bits) none, Array.replicate (2 ^ bits) 0⟩).2
      (hash (base ^ index)) (base ^ index) (2 ^ bits) 0 = some answer := by
  rw [Cryptopals.BoundedTableWalk.split_walk_initial]
  exact split_table_no_overflow bits hash base width index fits before

end Cryptopals.BoundedTableInsertion
