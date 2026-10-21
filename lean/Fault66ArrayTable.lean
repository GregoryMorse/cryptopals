import Fault66ProbeWalk

set_option autoImplicit false

/-! The Python manual baby table stores optional `(point, first index)` pairs
in an array.  The functional slot model already proves collision and
first-insert behavior.  This module connects its bounded probe and insertion
to an actual fixed-size Lean array using the same indexed reads and writes. -/
namespace Cryptopals.Fault66ArrayTable

open Cryptopals.Fault66ProbeMap

variable {K : Type*} [DecidableEq K]
variable (capacity : Nat) [NeZero capacity]

abbrev Entries (K : Type*) := Array (Option (K × Nat))

def slotsOfArray (array : Entries K) : Slots K capacity :=
  fun slot => array[slot.val]?.getD none

def arrayInsert (array : Entries K) (hash : K → ZMod capacity)
    (key : K) (index : Nat) : Entries K :=
  match insertSearch capacity (slotsOfArray capacity array) hash key
      capacity 0 with
  | some (.inr offset) =>
      array.setIfInBounds (hash key + offset).val (some (key, index))
  | _ => array

omit [DecidableEq K] in
theorem slots_of_array_replicate :
    slotsOfArray capacity (Array.replicate capacity (none : Option (K × Nat))) =
      (fun _ => none) := by
  funext slot
  simp [slotsOfArray, ZMod.val_lt]

omit [DecidableEq K] in
theorem slots_of_array_set (array : Entries K)
    (position : ZMod capacity) (key : K) (index : Nat)
    (size : array.size = capacity) :
    slotsOfArray capacity
      (array.setIfInBounds position.val (some (key, index))) =
      place capacity (slotsOfArray capacity array) position key index := by
  funext slot
  unfold slotsOfArray place
  rw [Array.getElem?_setIfInBounds]
  by_cases same : slot = position
  · subst slot
    simp [size, ZMod.val_lt]
  · have different : position.val ≠ slot.val := by
      intro equal
      exact same (ZMod.val_injective _ equal.symm)
    simp [different, same]

omit [NeZero capacity] in
theorem array_insert_size (array : Entries K)
    (hash : K → ZMod capacity) (key : K) (index : Nat) :
    (arrayInsert capacity array hash key index).size = array.size := by
  unfold arrayInsert
  split <;> simp

theorem array_insert_refines (array : Entries K)
    (hash : K → ZMod capacity) (key : K) (index : Nat)
    (size : array.size = capacity) :
    slotsOfArray capacity (arrayInsert capacity array hash key index) =
      sourceInsert capacity (slotsOfArray capacity array) hash key index := by
  unfold arrayInsert sourceInsert
  cases found : insertSearch capacity (slotsOfArray capacity array)
      hash key capacity 0 with
  | none => simp
  | some result =>
      cases result with
      | inl old => simp
      | inr offset =>
          simpa [found] using
            (slots_of_array_set capacity array (hash key + offset)
              key index size)

def arrayBabyTable {G : Type*} [Monoid G] [DecidableEq G]
    (hash : G → ZMod capacity) (base : G) : Nat → Entries G
  | 0 => Array.replicate capacity none
  | n + 1 => arrayInsert capacity (arrayBabyTable hash base n)
      hash (base ^ n) n

omit [NeZero capacity] in
theorem array_baby_table_size {G : Type*} [Monoid G] [DecidableEq G]
    (hash : G → ZMod capacity) (base : G) (n : Nat) :
    (arrayBabyTable capacity hash base n).size = capacity := by
  induction n with
  | zero => simp [arrayBabyTable]
  | succ n ih =>
      simp only [arrayBabyTable, array_insert_size]
      exact ih

theorem array_baby_table_refines {G : Type*} [Monoid G] [DecidableEq G]
    (hash : G → ZMod capacity) (base : G) (n : Nat) :
    slotsOfArray capacity (arrayBabyTable capacity hash base n) =
      sourceBabyTable capacity hash base n := by
  induction n with
  | zero => simpa [arrayBabyTable, sourceBabyTable] using
      (slots_of_array_replicate capacity (K := G))
  | succ n ih =>
      simp only [arrayBabyTable, sourceBabyTable]
      rw [array_insert_refines capacity _ hash (base ^ n) n
        (array_baby_table_size capacity hash base n), ih]

theorem array_baby_lookup {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → ZMod capacity) (base : G) (width : Nat)
    (fits : 2 * width ≤ capacity) (query : G) :
    lookup capacity
      (slotsOfArray capacity (arrayBabyTable capacity hash base width))
      hash query = Cryptopals.ExecutableBoundedLog.babyLookup base width query := by
  rw [array_baby_table_refines]
  exact source_full_baby_lookup capacity hash base width fits query

/-! C# keeps the optional key and its first index in parallel arrays.  The
key slot is written first and the index slot second; the pair denotes the
same table entry whenever both arrays retain the configured capacity. -/
structure SplitEntries (K : Type*) where
  keys : Array (Option K)
  indices : Array Nat

def slotsOfSplit (table : SplitEntries K) : Slots K capacity :=
  fun slot =>
    match table.keys[slot.val]? with
    | some (some key) => some (key, table.indices[slot.val]?.getD 0)
    | _ => none

def splitInsert (table : SplitEntries K) (hash : K → ZMod capacity)
    (key : K) (index : Nat) : SplitEntries K :=
  match insertSearch capacity (slotsOfSplit capacity table) hash key
      capacity 0 with
  | some (.inr offset) =>
      let position := (hash key + offset).val
      { keys := table.keys.setIfInBounds position (some key)
        indices := table.indices.setIfInBounds position index }
  | _ => table

omit [DecidableEq K] in
theorem slots_of_split_empty :
    slotsOfSplit capacity
      ⟨Array.replicate capacity (none : Option K),
        Array.replicate capacity 0⟩ = (fun _ => none) := by
  funext slot
  simp [slotsOfSplit, ZMod.val_lt]

omit [DecidableEq K] in
theorem slots_of_split_set (table : SplitEntries K)
    (position : ZMod capacity) (key : K) (index : Nat)
    (keysSize : table.keys.size = capacity)
    (indicesSize : table.indices.size = capacity) :
    slotsOfSplit capacity
      ⟨table.keys.setIfInBounds position.val (some key),
        table.indices.setIfInBounds position.val index⟩ =
      place capacity (slotsOfSplit capacity table) position key index := by
  funext slot
  unfold slotsOfSplit place
  simp only [Array.getElem?_setIfInBounds]
  by_cases same : slot = position
  · subst slot
    simp [keysSize, indicesSize, ZMod.val_lt]
  · have different : position.val ≠ slot.val := by
      intro equal
      exact same (ZMod.val_injective _ equal.symm)
    simp [different, same]

omit [NeZero capacity] in
theorem split_insert_sizes (table : SplitEntries K)
    (hash : K → ZMod capacity) (key : K) (index : Nat) :
    (splitInsert capacity table hash key index).keys.size =
      table.keys.size ∧
    (splitInsert capacity table hash key index).indices.size =
      table.indices.size := by
  unfold splitInsert
  split <;> simp

theorem split_insert_refines (table : SplitEntries K)
    (hash : K → ZMod capacity) (key : K) (index : Nat)
    (keysSize : table.keys.size = capacity)
    (indicesSize : table.indices.size = capacity) :
    slotsOfSplit capacity (splitInsert capacity table hash key index) =
      sourceInsert capacity (slotsOfSplit capacity table) hash key index := by
  unfold splitInsert sourceInsert
  cases found : insertSearch capacity (slotsOfSplit capacity table)
      hash key capacity 0 with
  | none => simp
  | some result =>
      cases result with
      | inl old => simp
      | inr offset =>
          simpa using slots_of_split_set capacity table
            (hash key + offset) key index keysSize indicesSize

def splitBabyTable {G : Type*} [Monoid G] [DecidableEq G]
    (hash : G → ZMod capacity) (base : G) : Nat → SplitEntries G
  | 0 => ⟨Array.replicate capacity none, Array.replicate capacity 0⟩
  | n + 1 => splitInsert capacity (splitBabyTable hash base n)
      hash (base ^ n) n

omit [NeZero capacity] in
theorem split_baby_table_sizes {G : Type*} [Monoid G] [DecidableEq G]
    (hash : G → ZMod capacity) (base : G) (n : Nat) :
    (splitBabyTable capacity hash base n).keys.size = capacity ∧
    (splitBabyTable capacity hash base n).indices.size = capacity := by
  induction n with
  | zero => simp [splitBabyTable]
  | succ n ih =>
      simp only [splitBabyTable]
      obtain ⟨keysSize, indicesSize⟩ :=
        split_insert_sizes capacity (splitBabyTable capacity hash base n)
          hash (base ^ n) n
      exact ⟨keysSize.trans ih.1, indicesSize.trans ih.2⟩

theorem split_baby_table_refines {G : Type*} [Monoid G] [DecidableEq G]
    (hash : G → ZMod capacity) (base : G) (n : Nat) :
    slotsOfSplit capacity (splitBabyTable capacity hash base n) =
      sourceBabyTable capacity hash base n := by
  induction n with
  | zero => simpa [splitBabyTable, sourceBabyTable] using
      (slots_of_split_empty capacity (K := G))
  | succ n ih =>
      simp only [splitBabyTable, sourceBabyTable]
      obtain ⟨keysSize, indicesSize⟩ :=
        split_baby_table_sizes capacity hash base n
      rw [split_insert_refines capacity _ hash (base ^ n) n
        keysSize indicesSize, ih]

theorem split_baby_lookup {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → ZMod capacity) (base : G) (width : Nat)
    (fits : 2 * width ≤ capacity) (query : G) :
    lookup capacity
      (slotsOfSplit capacity (splitBabyTable capacity hash base width))
      hash query = Cryptopals.ExecutableBoundedLog.babyLookup base width query := by
  rw [split_baby_table_refines]
  exact source_full_baby_lookup capacity hash base width fits query

def arrayBoundedLog {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → ZMod capacity) (base target : G) (upper : Nat) :
    Option Nat :=
  let width := Nat.sqrt upper + 1
  let babies := arrayBabyTable capacity hash base width
  Cryptopals.Fault66HostWalk.giantLoop
    (fun query => lookup capacity (slotsOfArray capacity babies) hash query)
    base target upper width (base ^ width)⁻¹ width 0 target

def splitBoundedLog {G : Type*} [CommGroup G] [DecidableEq G]
    (hash : G → ZMod capacity) (base target : G) (upper : Nat) :
    Option Nat :=
  let width := Nat.sqrt upper + 1
  let babies := splitBabyTable capacity hash base width
  Cryptopals.Fault66HostWalk.giantLoop
    (fun query => lookup capacity (slotsOfSplit capacity babies) hash query)
    base target upper width (base ^ width)⁻¹ width 0 target

theorem array_bounded_eq_probe {G : Type*}
    [CommGroup G] [DecidableEq G]
    (hash : G → ZMod capacity) (base target : G) (upper : Nat) :
    arrayBoundedLog capacity hash base target upper =
      Cryptopals.Fault66ProbeWalk.probeBoundedLog
        capacity hash base target upper := by
  dsimp only [arrayBoundedLog, Cryptopals.Fault66ProbeWalk.probeBoundedLog]
  rw [array_baby_table_refines]

theorem split_bounded_eq_probe {G : Type*}
    [CommGroup G] [DecidableEq G]
    (hash : G → ZMod capacity) (base target : G) (upper : Nat) :
    splitBoundedLog capacity hash base target upper =
      Cryptopals.Fault66ProbeWalk.probeBoundedLog
        capacity hash base target upper := by
  dsimp only [splitBoundedLog, Cryptopals.Fault66ProbeWalk.probeBoundedLog]
  rw [split_baby_table_refines]

theorem array_bounded_recovers {G : Type*}
    [CommGroup G] [DecidableEq G]
    (hash : G → ZMod capacity) (base target : G)
    (exponent upper : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ capacity)
    (within : exponent ≤ upper) (targetValue : target = base ^ exponent)
    (orderBound : upper < orderOf base) :
    arrayBoundedLog capacity hash base target upper = some exponent := by
  rw [array_bounded_eq_probe]
  exact Cryptopals.Fault66ProbeWalk.probe_bounded_recovers_exponent
    capacity hash base target exponent upper fits within targetValue orderBound

theorem split_bounded_recovers {G : Type*}
    [CommGroup G] [DecidableEq G]
    (hash : G → ZMod capacity) (base target : G)
    (exponent upper : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ capacity)
    (within : exponent ≤ upper) (targetValue : target = base ^ exponent)
    (orderBound : upper < orderOf base) :
    splitBoundedLog capacity hash base target upper = some exponent := by
  rw [split_bounded_eq_probe]
  exact Cryptopals.Fault66ProbeWalk.probe_bounded_recovers_exponent
    capacity hash base target exponent upper fits within targetValue orderBound

end Cryptopals.Fault66ArrayTable
