import SchoofCrtStepWork
import Mathlib.Data.List.Nodup

set_option autoImplicit false

/-! Manual mathematical semantics for the controller's exact-residue map.
Update preserves insertion order and replaces an existing key's value.
All reached key comparisons and copied cells are priced without a hash
distribution assumption. The later refinement uses lookup of this map. -/
namespace Cryptopals.SEAObservationCacheWork

open SchoofCrtStepWork

abbrev Cache := List (Nat × Int)

def keys (cache : Cache) : List Nat := cache.map Prod.fst

def lookup (key : Nat) : Cache → Option Int
  | [] => none
  | (old, value) :: rest => if old = key then some value else lookup key rest

def writeCost (key : Nat) (value : Int) : Nat := charge key 0 + charge value 0 + 4

structure Report where
  values : Cache
  work : Nat

def put (key : Nat) (value : Int) : Cache → Report
  | [] => ⟨[(key, value)], writeCost key value + 1⟩
  | (old, previous) :: rest =>
      if old = key then
        ⟨(key, value) :: rest, charge old key + writeCost key value + 3⟩
      else
        let tail := put key value rest
        ⟨(old, previous) :: tail.values, charge old key + tail.work + 2⟩

theorem lookup_put_same (key : Nat) (value : Int) (cache : Cache) :
    lookup key (put key value cache).values = some value := by
  induction cache with
  | nil => simp [put, lookup]
  | cons item rest ih =>
      rcases item with ⟨old, previous⟩
      by_cases same : old = key
      · simp [put, same, lookup]
      · simp [put, same, lookup, ih]

theorem lookup_put_other (key other : Nat) (value : Int) (cache : Cache) (different : other ≠ key) :
    lookup other (put key value cache).values = lookup other cache := by
  induction cache with
  | nil => simp [put, lookup, Ne.symm different]
  | cons item rest ih =>
      rcases item with ⟨old, previous⟩
      by_cases same : old = key
      · subst old
        simp [put, lookup, Ne.symm different]
      · simp only [put, same, ite_false, lookup]
        split <;> simp_all

theorem keys_put (key : Nat) (value : Int) (cache : Cache) :
    keys (put key value cache).values =
      if key ∈ keys cache then keys cache else keys cache ++ [key] := by
  induction cache with
  | nil => simp [keys, put]
  | cons item rest ih =>
      rcases item with ⟨old, previous⟩
      by_cases same : old = key
      · subst old
        simp [keys, put]
      · simp only [put, same, ite_false]
        change old :: keys (put key value rest).values =
          if key ∈ old :: keys rest then old :: keys rest else (old :: keys rest) ++ [key]
        rw [ih]
        simp only [List.mem_cons, Ne.symm same, false_or, List.cons_append]
        split_ifs <;> rfl

theorem put_length (key : Nat) (value : Int) (cache : Cache) :
    (put key value cache).values.length ≤ cache.length + 1 := by
  have found := keys_put key value cache
  by_cases present : key ∈ keys cache
  · rw [ite_eq_left present] at found
    have lengths := congrArg List.length found
    simp only [keys, List.length_map] at lengths
    omega
  · rw [ite_eq_right present] at found
    have lengths := congrArg List.length found
    simp only [keys, List.length_map, List.length_append, List.length_singleton] at lengths
    omega

theorem keys_nodup (key : Nat) (value : Int) (cache : Cache) (distinct : (keys cache).Nodup) :
    (keys (put key value cache).values).Nodup := by
  rw [keys_put]
  split
  · exact distinct
  · rename_i absent
    simp [List.nodup_append, distinct]
    intro old member same
    exact absent (same ▸ member)

theorem entries_put (predicate : Nat → Int → Prop) (key : Nat) (value : Int) (cache : Cache)
    (old : ∀ item ∈ cache, predicate item.1 item.2) (new : predicate key value) :
    ∀ item ∈ (put key value cache).values, predicate item.1 item.2 := by
  induction cache with
  | nil => simpa only [put, List.mem_singleton, forall_eq] using new
  | cons item rest ih =>
      rcases item with ⟨previous, stored⟩
      have restGood : ∀ entry ∈ rest, predicate entry.1 entry.2 :=
        fun entry member => old entry (List.mem_cons_of_mem _ member)
      by_cases same : previous = key
      · simp only [put, same, ite_true]
        intro entry member
        rcases List.mem_cons.mp member with rfl | member
        · exact new
        · exact restGood entry member
      · simp only [put, same, ite_false]
        intro entry member
        rcases List.mem_cons.mp member with rfl | member
        · exact old (previous, stored) List.mem_cons_self
        · exact ih restGood entry member

def budget (bits length : Nat) : Nat :=
  length * ((2 * bits + 1)^2 + 3) + 2 * (2 * bits + 1)^2 + 5

theorem complete_cost (bits key : Nat) (value : Int) (cache : Cache)
    (keyBound : key.size ≤ bits) (valueBound : value.natAbs.size ≤ bits)
    (bounded : ∀ item ∈ cache, item.1.size ≤ bits) :
    (put key value cache).work ≤ budget bits cache.length := by
  have written : writeCost key value ≤ 2 * (2 * bits + 1)^2 + 4 := by
    have first := charge_bound (key : Int) 0 bits (by simpa using keyBound) (by simp)
    have second := charge_bound value 0 bits valueBound (by simp)
    unfold writeCost
    omega
  induction cache with
  | nil => simp only [put, budget, List.length_nil, Nat.zero_mul]; omega
  | cons item rest ih =>
      rcases item with ⟨previous, stored⟩
      have compared := charge_bound (previous : Int) key bits
        (by simpa only [Int.natAbs_natCast] using bounded (previous, stored) List.mem_cons_self)
        (by simpa only [Int.natAbs_natCast] using keyBound)
      have tail := ih (fun entry member => bounded entry (List.mem_cons_of_mem _ member))
      unfold budget at tail ⊢
      simp only [put, List.length_cons, Nat.add_mul, Nat.one_mul]
      split <;> dsimp only <;> omega

end Cryptopals.SEAObservationCacheWork
