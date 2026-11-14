import Std

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.LZSS

abbrev Byte := BitVec 8
abbrev Triple := Byte × Byte × Byte
abbrev Cache := Triple → List Nat

def byteAt (input : List Byte) (index : Nat) : Byte := input[index]?.getD 0

def triple (input : List Byte) (index : Nat) : Triple :=
  (byteAt input index, byteAt input (index + 1), byteAt input (index + 2))

/-- The dictionary retains all earlier eligible positions, including stale
positions; the distance test is made by the later match scan. -/
def positionsBefore (input : List Byte) (index : Nat) (key : Triple) : List Nat :=
  (List.range index).filter fun position => decide
    (position + 3 ≤ input.length ∧ triple input position = key)

def emptyCache : Cache := fun _ => []

def cacheOne (input : List Byte) (cache : Cache) (position : Nat) : Cache :=
  fun key => if position + 3 ≤ input.length ∧ triple input position = key
    then cache key ++ [position] else cache key

/-- Exactly the native loop over every newly consumed position. -/
def cacheRange (input : List Byte) (cache : Cache) (index : Nat) : Nat → Cache
  | 0 => cache
  | count + 1 => cacheOne input (cacheRange input cache index count) (index + count)

def CacheExact (input : List Byte) (index : Nat) (cache : Cache) : Prop :=
  ∀ key, cache key = positionsBefore input index key

theorem empty_cache_exact (input : List Byte) : CacheExact input 0 emptyCache := by
  intro key
  simp [emptyCache, positionsBefore]

theorem positions_before_succ (input : List Byte) (index : Nat) (key : Triple) :
    positionsBefore input (index + 1) key =
      if index + 3 ≤ input.length ∧ triple input index = key
      then positionsBefore input index key ++ [index]
      else positionsBefore input index key := by
  simp only [positionsBefore, List.range_succ, List.filter_append]
  by_cases accepted : index + 3 ≤ input.length ∧ triple input index = key
  · simp [accepted]
  · simp [accepted]

theorem cache_one_exact (input : List Byte) (index : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) :
    CacheExact input (index + 1) (cacheOne input cache index) := by
  intro key
  rw [positions_before_succ]
  simp only [cacheOne, exactCache key]

theorem cache_range_exact (input : List Byte) (index count : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) :
    CacheExact input (index + count) (cacheRange input cache index count) := by
  induction count with
  | zero => simpa [cacheRange] using exactCache
  | succ count ih =>
      simpa [cacheRange, Nat.add_assoc] using
        cache_one_exact input (index + count) (cacheRange input cache index count) ih

theorem mem_positions_before (input : List Byte) (index start : Nat) (key : Triple) :
    start ∈ positionsBefore input index key ↔
      start < index ∧ start + 3 ≤ input.length ∧ triple input start = key := by
  simp [positionsBefore, List.mem_filter, List.mem_range]

theorem cache_complete (input : List Byte) (index start : Nat) (cache : Cache)
    (exactCache : CacheExact input index cache) :
    start ∈ cache (triple input index) ↔
      start < index ∧ start + 3 ≤ input.length ∧ triple input start = triple input index := by
  rw [exactCache, mem_positions_before]

theorem positions_before_nodup (input : List Byte) (index : Nat) (key : Triple) :
    (positionsBefore input index key).Nodup := by
  exact List.Sublist.nodup List.filter_sublist List.nodup_range

theorem positions_before_sublist (input : List Byte) (index : Nat) (key : Triple) :
    (positionsBefore input index key).Sublist (List.range index) :=
  List.filter_sublist

end Cryptopals.LZSS
