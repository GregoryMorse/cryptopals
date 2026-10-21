import Fault66ArrayTable

set_option autoImplicit false

/-! The manual baby tables advance their array index with
`(slot + 1) & (capacity - 1)`.  These source-shaped scans connect that
iterated mask to the bounded cyclic probes used in the array proof. -/
namespace Cryptopals.Fault66MaskedArray

open Cryptopals.Fault66ArrayTable
open Cryptopals.Fault66ProbeMap
open Cryptopals.Fault66ProbeCapacity

theorem masked_probe_val (bits start offset : Nat) :
    maskedProbe bits start offset =
      ((start : ZMod (2 ^ bits)) + offset).val := by
  have within : maskedProbe bits start offset < 2 ^ bits := by
    rw [masked_probe_eq_mod]
    exact Nat.mod_lt _ (pow_pos (by norm_num) _)
  have castValue :
      ((maskedProbe bits start offset : ZMod (2 ^ bits))).val =
        maskedProbe bits start offset := by
    simp [ZMod.val_natCast, Nat.mod_eq_of_lt within]
  calc
    maskedProbe bits start offset =
        ((maskedProbe bits start offset : ZMod (2 ^ bits))).val :=
      castValue.symm
    _ = ((start : ZMod (2 ^ bits)) + offset).val := by
      exact congrArg ZMod.val (masked_probe_eq_cyclic bits start offset)

variable {K : Type*} [DecidableEq K]

def maskedArrayScan (bits : Nat) (array : Entries K)
    (start : Nat) (key : K) : Nat → Nat → Option Nat
  | 0, _ => none
  | fuel + 1, offset =>
      match array[maskedProbe bits start offset]? with
      | some (some (stored, index)) =>
          if stored = key then some index
          else maskedArrayScan bits array start key fuel (offset + 1)
      | _ => none

def maskedArrayInsertSearch (bits : Nat) (array : Entries K)
    (start : Nat) (key : K) : Nat → Nat → Option (Nat ⊕ Nat)
  | 0, _ => none
  | fuel + 1, offset =>
      match array[maskedProbe bits start offset]? with
      | some none => some (.inr offset)
      | some (some (stored, index)) =>
          if stored = key then some (.inl index)
          else maskedArrayInsertSearch bits array start key fuel (offset + 1)
      | none => none

def maskedArrayInsert (bits : Nat) (array : Entries K)
    (start : Nat) (key : K) (index : Nat) : Entries K :=
  match maskedArrayInsertSearch bits array start key (2 ^ bits) 0 with
  | some (.inr offset) =>
      array.setIfInBounds (maskedProbe bits start offset)
        (some (key, index))
  | _ => array

theorem masked_array_scan_eq (bits : Nat) (array : Entries K)
    (start : Nat) (key : K) (fuel offset : Nat) :
    maskedArrayScan bits array start key fuel offset =
      scan (2 ^ bits) (slotsOfArray (2 ^ bits) array)
        (fun _ => (start : ZMod (2 ^ bits))) key fuel offset := by
  induction fuel generalizing offset with
  | zero => rfl
  | succ fuel ih =>
      simp only [maskedArrayScan, scan, slotsOfArray,
        ← masked_probe_val bits start offset]
      cases current : array[maskedProbe bits start offset]? with
      | none => simp
      | some entry =>
          cases entry with
          | none => simp
          | some pair =>
              obtain ⟨stored, index⟩ := pair
              by_cases same : stored = key
              · simp [same]
              · simpa [current, same] using ih (offset + 1)

theorem masked_array_insert_search_eq (bits : Nat) (array : Entries K)
    (start : Nat) (key : K) (fuel offset : Nat)
    (size : array.size = 2 ^ bits) :
    maskedArrayInsertSearch bits array start key fuel offset =
      insertSearch (2 ^ bits) (slotsOfArray (2 ^ bits) array)
        (fun _ => (start : ZMod (2 ^ bits))) key fuel offset := by
  induction fuel generalizing offset with
  | zero => rfl
  | succ fuel ih =>
      simp only [maskedArrayInsertSearch, insertSearch, slotsOfArray,
        ← masked_probe_val bits start offset]
      have within : maskedProbe bits start offset < array.size := by
        rw [size, masked_probe_eq_mod]
        exact Nat.mod_lt _ (pow_pos (by norm_num) _)
      cases current : array[maskedProbe bits start offset]? with
      | none =>
          have outside : array.size ≤ maskedProbe bits start offset :=
            Array.getElem?_eq_none_iff.mp current
          omega
      | some entry =>
          cases entry with
          | none => simp
          | some pair =>
              obtain ⟨stored, index⟩ := pair
              by_cases same : stored = key
              · simp [same]
              · simpa [current, same] using ih (offset + 1)

theorem masked_array_insert_eq (bits : Nat) (array : Entries K)
    (start : Nat) (key : K) (index : Nat)
    (size : array.size = 2 ^ bits) :
    maskedArrayInsert bits array start key index =
      arrayInsert (2 ^ bits) array
        (fun _ => (start : ZMod (2 ^ bits))) key index := by
  unfold maskedArrayInsert arrayInsert
  rw [masked_array_insert_search_eq bits array start key
    (2 ^ bits) 0 size]
  cases search : insertSearch (2 ^ bits) (slotsOfArray (2 ^ bits) array)
      (fun _ => (start : ZMod (2 ^ bits))) key (2 ^ bits) 0 with
  | none => simp
  | some result =>
      cases result with
      | inl old => simp
      | inr offset =>
          simp [masked_probe_val bits start offset]

def maskedSplitScan (bits : Nat) (table : SplitEntries K)
    (start : Nat) (key : K) : Nat → Nat → Option Nat
  | 0, _ => none
  | fuel + 1, offset =>
      let position := maskedProbe bits start offset
      match table.keys[position]? with
      | some (some stored) =>
          if stored = key then some (table.indices[position]?.getD 0)
          else maskedSplitScan bits table start key fuel (offset + 1)
      | _ => none

def maskedSplitInsertSearch (bits : Nat) (table : SplitEntries K)
    (start : Nat) (key : K) : Nat → Nat → Option (Nat ⊕ Nat)
  | 0, _ => none
  | fuel + 1, offset =>
      let position := maskedProbe bits start offset
      match table.keys[position]? with
      | some none => some (.inr offset)
      | some (some stored) =>
          if stored = key then
            some (.inl (table.indices[position]?.getD 0))
          else maskedSplitInsertSearch bits table start key fuel (offset + 1)
      | none => none

def maskedSplitInsert (bits : Nat) (table : SplitEntries K)
    (start : Nat) (key : K) (index : Nat) : SplitEntries K :=
  match maskedSplitInsertSearch bits table start key (2 ^ bits) 0 with
  | some (.inr offset) =>
      let position := maskedProbe bits start offset
      { keys := table.keys.setIfInBounds position (some key)
        indices := table.indices.setIfInBounds position index }
  | _ => table

theorem masked_split_scan_eq (bits : Nat) (table : SplitEntries K)
    (start : Nat) (key : K) (fuel offset : Nat) :
    maskedSplitScan bits table start key fuel offset =
      scan (2 ^ bits) (slotsOfSplit (2 ^ bits) table)
        (fun _ => (start : ZMod (2 ^ bits))) key fuel offset := by
  induction fuel generalizing offset with
  | zero => rfl
  | succ fuel ih =>
      simp only [maskedSplitScan, scan, slotsOfSplit,
        ← masked_probe_val bits start offset]
      cases current : table.keys[maskedProbe bits start offset]? with
      | none => simp
      | some entry =>
          cases entry with
          | none => simp
          | some stored =>
              by_cases same : stored = key
              · simp [same]
              · simpa [current, same] using ih (offset + 1)

theorem masked_split_insert_search_eq (bits : Nat)
    (table : SplitEntries K) (start : Nat) (key : K)
    (fuel offset : Nat) (size : table.keys.size = 2 ^ bits) :
    maskedSplitInsertSearch bits table start key fuel offset =
      insertSearch (2 ^ bits) (slotsOfSplit (2 ^ bits) table)
        (fun _ => (start : ZMod (2 ^ bits))) key fuel offset := by
  induction fuel generalizing offset with
  | zero => rfl
  | succ fuel ih =>
      simp only [maskedSplitInsertSearch, insertSearch, slotsOfSplit,
        ← masked_probe_val bits start offset]
      have within : maskedProbe bits start offset < table.keys.size := by
        rw [size, masked_probe_eq_mod]
        exact Nat.mod_lt _ (pow_pos (by norm_num) _)
      cases current : table.keys[maskedProbe bits start offset]? with
      | none =>
          have outside : table.keys.size ≤ maskedProbe bits start offset :=
            Array.getElem?_eq_none_iff.mp current
          omega
      | some entry =>
          cases entry with
          | none => simp
          | some stored =>
              by_cases same : stored = key
              · simp [same]
              · simpa [current, same] using ih (offset + 1)

theorem masked_split_insert_eq (bits : Nat) (table : SplitEntries K)
    (start : Nat) (key : K) (index : Nat)
    (size : table.keys.size = 2 ^ bits) :
    maskedSplitInsert bits table start key index =
      splitInsert (2 ^ bits) table
        (fun _ => (start : ZMod (2 ^ bits))) key index := by
  unfold maskedSplitInsert splitInsert
  rw [masked_split_insert_search_eq bits table start key
    (2 ^ bits) 0 size]
  cases search : insertSearch (2 ^ bits) (slotsOfSplit (2 ^ bits) table)
      (fun _ => (start : ZMod (2 ^ bits))) key (2 ^ bits) 0 with
  | none => simp
  | some result =>
      cases result with
      | inl old => simp
      | inr offset =>
          simp [masked_probe_val bits start offset]

theorem insert_search_hash_congr (capacity : Nat) [NeZero capacity]
    (slots : Slots K capacity) (left right : K → ZMod capacity)
    (key : K) (fuel offset : Nat) (same : left key = right key) :
    insertSearch capacity slots left key fuel offset =
      insertSearch capacity slots right key fuel offset := by
  induction fuel generalizing offset with
  | zero => rfl
  | succ fuel ih =>
      simp only [insertSearch]
      rw [← same]
      cases current : slots (left key + offset) with
      | none => rfl
      | some entry =>
          obtain ⟨stored, index⟩ := entry
          by_cases equal : stored = key
          · simp [equal]
          · simpa [equal] using ih (offset + 1)

theorem scan_hash_congr (capacity : Nat) [NeZero capacity]
    (slots : Slots K capacity) (left right : K → ZMod capacity)
    (key : K) (fuel offset : Nat) (same : left key = right key) :
    scan capacity slots left key fuel offset =
      scan capacity slots right key fuel offset := by
  induction fuel generalizing offset with
  | zero => rfl
  | succ fuel ih =>
      simp only [scan]
      rw [← same]
      cases current : slots (left key + offset) with
      | none => rfl
      | some entry =>
          obtain ⟨stored, index⟩ := entry
          by_cases equal : stored = key
          · simp [equal]
          · simpa [equal] using ih (offset + 1)

theorem array_insert_hash_congr (capacity : Nat) [NeZero capacity]
    (array : Entries K) (left right : K → ZMod capacity)
    (key : K) (index : Nat) (same : left key = right key) :
    arrayInsert capacity array left key index =
      arrayInsert capacity array right key index := by
  unfold arrayInsert
  rw [insert_search_hash_congr capacity (slotsOfArray capacity array)
    left right key capacity 0 same]
  rw [same]

theorem split_insert_hash_congr (capacity : Nat) [NeZero capacity]
    (table : SplitEntries K) (left right : K → ZMod capacity)
    (key : K) (index : Nat) (same : left key = right key) :
    splitInsert capacity table left key index =
      splitInsert capacity table right key index := by
  unfold splitInsert
  rw [insert_search_hash_congr capacity (slotsOfSplit capacity table)
    left right key capacity 0 same]
  rw [same]

theorem masked_array_insert_refines (bits : Nat) (array : Entries K)
    (hash : K → Nat) (key : K) (index : Nat)
    (size : array.size = 2 ^ bits) :
    maskedArrayInsert bits array (hash key) key index =
      arrayInsert (2 ^ bits) array
        (fun item => (hash item : ZMod (2 ^ bits))) key index := by
  rw [masked_array_insert_eq bits array (hash key) key index size]
  exact array_insert_hash_congr (2 ^ bits) array
    (fun _ => (hash key : ZMod (2 ^ bits)))
    (fun item => (hash item : ZMod (2 ^ bits))) key index rfl

theorem masked_split_insert_refines (bits : Nat) (table : SplitEntries K)
    (hash : K → Nat) (key : K) (index : Nat)
    (size : table.keys.size = 2 ^ bits) :
    maskedSplitInsert bits table (hash key) key index =
      splitInsert (2 ^ bits) table
        (fun item => (hash item : ZMod (2 ^ bits))) key index := by
  rw [masked_split_insert_eq bits table (hash key) key index size]
  exact split_insert_hash_congr (2 ^ bits) table
    (fun _ => (hash key : ZMod (2 ^ bits)))
    (fun item => (hash item : ZMod (2 ^ bits))) key index rfl

theorem masked_array_lookup_eq (bits : Nat) (array : Entries K)
    (hash : K → Nat) (key : K) :
    maskedArrayScan bits array (hash key) key (2 ^ bits) 0 =
      lookup (2 ^ bits) (slotsOfArray (2 ^ bits) array)
        (fun item => (hash item : ZMod (2 ^ bits))) key := by
  unfold lookup
  rw [masked_array_scan_eq]
  exact scan_hash_congr (2 ^ bits) (slotsOfArray (2 ^ bits) array)
    (fun _ => (hash key : ZMod (2 ^ bits)))
    (fun item => (hash item : ZMod (2 ^ bits))) key (2 ^ bits) 0 rfl

theorem masked_split_lookup_eq (bits : Nat) (table : SplitEntries K)
    (hash : K → Nat) (key : K) :
    maskedSplitScan bits table (hash key) key (2 ^ bits) 0 =
      lookup (2 ^ bits) (slotsOfSplit (2 ^ bits) table)
        (fun item => (hash item : ZMod (2 ^ bits))) key := by
  unfold lookup
  rw [masked_split_scan_eq]
  exact scan_hash_congr (2 ^ bits) (slotsOfSplit (2 ^ bits) table)
    (fun _ => (hash key : ZMod (2 ^ bits)))
    (fun item => (hash item : ZMod (2 ^ bits))) key (2 ^ bits) 0 rfl

def maskedArrayBabyTable {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) : Nat → Entries G
  | 0 => Array.replicate (2 ^ bits) none
  | n + 1 => maskedArrayInsert bits (maskedArrayBabyTable bits hash base n)
      (hash (base ^ n)) (base ^ n) n

def maskedSplitBabyTable {G : Type*} [Monoid G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base : G) : Nat → SplitEntries G
  | 0 => ⟨Array.replicate (2 ^ bits) none,
      Array.replicate (2 ^ bits) 0⟩
  | n + 1 => maskedSplitInsert bits (maskedSplitBabyTable bits hash base n)
      (hash (base ^ n)) (base ^ n) n

theorem masked_array_baby_table_refines {G : Type*}
    [Monoid G] [DecidableEq G] (bits : Nat)
    (hash : G → Nat) (base : G) (n : Nat) :
    maskedArrayBabyTable bits hash base n =
      arrayBabyTable (2 ^ bits)
        (fun item => (hash item : ZMod (2 ^ bits))) base n := by
  induction n with
  | zero => rfl
  | succ n ih =>
      simp only [maskedArrayBabyTable, arrayBabyTable]
      rw [ih]
      exact masked_array_insert_refines bits _ hash (base ^ n) n
        (array_baby_table_size (2 ^ bits)
          (fun item => (hash item : ZMod (2 ^ bits))) base n)

theorem masked_split_baby_table_refines {G : Type*}
    [Monoid G] [DecidableEq G] (bits : Nat)
    (hash : G → Nat) (base : G) (n : Nat) :
    maskedSplitBabyTable bits hash base n =
      splitBabyTable (2 ^ bits)
        (fun item => (hash item : ZMod (2 ^ bits))) base n := by
  induction n with
  | zero => rfl
  | succ n ih =>
      simp only [maskedSplitBabyTable, splitBabyTable]
      rw [ih]
      exact masked_split_insert_refines bits _ hash (base ^ n) n
        (split_baby_table_sizes (2 ^ bits)
          (fun item => (hash item : ZMod (2 ^ bits))) base n).1

def maskedArrayBoundedLog {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G)
    (upper : Nat) : Option Nat :=
  let width := Nat.sqrt upper + 1
  let babies := maskedArrayBabyTable bits hash base width
  Cryptopals.Fault66HostWalk.giantLoop
    (fun query => maskedArrayScan bits babies (hash query)
      query (2 ^ bits) 0)
    base target upper width (base ^ width)⁻¹ width 0 target

def maskedSplitBoundedLog {G : Type*} [CommGroup G] [DecidableEq G]
    (bits : Nat) (hash : G → Nat) (base target : G)
    (upper : Nat) : Option Nat :=
  let width := Nat.sqrt upper + 1
  let babies := maskedSplitBabyTable bits hash base width
  Cryptopals.Fault66HostWalk.giantLoop
    (fun query => maskedSplitScan bits babies (hash query)
      query (2 ^ bits) 0)
    base target upper width (base ^ width)⁻¹ width 0 target

theorem masked_array_bounded_eq (bits : Nat) {G : Type*}
    [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) :
    maskedArrayBoundedLog bits hash base target upper =
      arrayBoundedLog (2 ^ bits)
        (fun item => (hash item : ZMod (2 ^ bits)))
        base target upper := by
  dsimp only [maskedArrayBoundedLog, arrayBoundedLog]
  rw [masked_array_baby_table_refines]
  congr 1
  funext query
  exact masked_array_lookup_eq bits _ hash query

theorem masked_split_bounded_eq (bits : Nat) {G : Type*}
    [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (upper : Nat) :
    maskedSplitBoundedLog bits hash base target upper =
      splitBoundedLog (2 ^ bits)
        (fun item => (hash item : ZMod (2 ^ bits)))
        base target upper := by
  dsimp only [maskedSplitBoundedLog, splitBoundedLog]
  rw [masked_split_baby_table_refines]
  congr 1
  funext query
  exact masked_split_lookup_eq bits _ hash query

theorem masked_array_bounded_recovers (bits : Nat) {G : Type*}
    [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (exponent upper : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits)
    (within : exponent ≤ upper) (targetValue : target = base ^ exponent)
    (orderBound : upper < orderOf base) :
    maskedArrayBoundedLog bits hash base target upper = some exponent := by
  rw [masked_array_bounded_eq]
  exact array_bounded_recovers (2 ^ bits)
    (fun item => (hash item : ZMod (2 ^ bits)))
    base target exponent upper fits within targetValue orderBound

theorem masked_split_bounded_recovers (bits : Nat) {G : Type*}
    [CommGroup G] [DecidableEq G]
    (hash : G → Nat) (base target : G) (exponent upper : Nat)
    (fits : 2 * (Nat.sqrt upper + 1) ≤ 2 ^ bits)
    (within : exponent ≤ upper) (targetValue : target = base ^ exponent)
    (orderBound : upper < orderOf base) :
    maskedSplitBoundedLog bits hash base target upper = some exponent := by
  rw [masked_split_bounded_eq]
  exact split_bounded_recovers (2 ^ bits)
    (fun item => (hash item : ZMod (2 ^ bits)))
    base target exponent upper fits within targetValue orderBound

end Cryptopals.Fault66MaskedArray
