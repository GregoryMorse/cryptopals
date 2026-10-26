import SchoofMemoScheduleMeaning
import SchoofMemoLookupWork

set_option autoImplicit false

/-! A manual value-returning cache lookup. The cost follows the same scan
that returns the value; it is not a second value query charged separately. -/
namespace Cryptopals.SchoofMemoCacheQuery

open SchoofMemoizedRecurrence SchoofMemoScheduleMeaning

structure Query (V : Type) where
  found : Option V
  cost : Nat

def lookup {V : Type} (n : Nat) : Cache V → Query V
  | [] => ⟨none,1⟩
  | (key,value)::rest =>
      if n=key then ⟨some value,SchoofMemoLookupWork.probeCost n key+1⟩ else
        let later := lookup n rest
        ⟨later.found,later.cost+SchoofMemoLookupWork.probeCost n key⟩

def keyList {V : Type} (cache : Cache V) : List Nat := cache.map Prod.fst

theorem lookup_value {V : Type} (n : Nat) (cache : Cache V) :
    (lookup n cache).found=cache.lookup n := by
  induction cache with
  | nil => rfl
  | cons pair rest ih =>
      obtain ⟨key,value⟩ := pair
      by_cases same : n=key
      · subst key
        simp only [lookup,↓reduceIte,List.lookup_cons,beq_self_eq_true]
      · simp only [lookup,ite_eq_right same,List.lookup_cons,beq_eq_false_iff_ne.mpr same]
        exact ih

theorem lookup_cost {V : Type} (n : Nat) (cache : Cache V) :
    (lookup n cache).cost=(SchoofMemoLookupWork.lookup n (keyList cache)).cost := by
  induction cache with
  | nil => rfl
  | cons pair rest ih =>
      obtain ⟨key,value⟩ := pair
      by_cases same : n=key
      · simp only [lookup,keyList,List.map_cons,SchoofMemoLookupWork.lookup,ite_eq_left same]
      · simp only [lookup,keyList,List.map_cons,SchoofMemoLookupWork.lookup,ite_eq_right same]
        exact congrArg (fun cost => cost+SchoofMemoLookupWork.probeCost n key) ih

theorem lookup_cost_bound {V : Type} (n bits : Nat) (cache : Cache V)
    (query : n.size ≤ bits) (bounded : ∀ key ∈ keyList cache, key.size ≤ bits) :
    (lookup n cache).cost ≤ cache.length*SchoofMemoLookupWork.probeBudget bits+1 := by
  rw [lookup_cost]
  have work := SchoofMemoLookupWork.lookup_cost_bound n bits (keyList cache) query bounded
  simpa only [keyList,List.length_map] using work

structure Invariant {V : Type} (spec : Nat → V) (bits : Nat) (cache : Cache V) : Prop where
  valid : Valid spec cache
  unique : (keyList cache).Nodup
  bounded : ∀ key ∈ keyList cache, key.size ≤ bits

theorem empty_invariant {V : Type} (spec : Nat → V) (bits : Nat) :
    Invariant spec bits [] := ⟨empty_valid spec,by simp [keyList],by simp [keyList]⟩

theorem list_member_iff {V : Type} (cache : Cache V) (key : Nat) :
    key ∈ keyList cache ↔ key ∈ keys cache := by
  simp only [keyList,keys,List.mem_toFinset]

theorem insert_invariant {V : Type} (spec : Nat → V) (bits : Nat) (cache : Cache V)
    (valid : Invariant spec bits cache) (n : Nat) (fresh : n ∉ keys cache) (bounded : n.size ≤ bits) :
    Invariant spec bits ((n,spec n)::cache) := by
  refine ⟨insert_valid spec cache valid.valid n,?_,?_⟩
  · change (n::keyList cache).Nodup
    exact List.nodup_cons.mpr ⟨fun member => fresh ((list_member_iff cache n).mp member),valid.unique⟩
  · intro key member
    change key ∈ n::keyList cache at member
    rcases List.mem_cons.mp member with same | old
    · simpa only [same] using bounded
    · exact valid.bounded key old

theorem key_card_length {V : Type} (cache : Cache V) (unique : (keyList cache).Nodup) :
    (keys cache).card=cache.length := by
  have size := List.toFinset_card_of_nodup unique
  simpa only [keys,keyList,List.length_map] using size

theorem lookup_key_cost_bound {V : Type} (spec : Nat → V) (n bits : Nat) (cache : Cache V)
    (valid : Invariant spec bits cache) (query : n.size ≤ bits) :
    (lookup n cache).cost ≤ (keys cache).card*SchoofMemoLookupWork.probeBudget bits+1 := by
  rw [key_card_length cache valid.unique]
  exact lookup_cost_bound n bits cache query valid.bounded

end Cryptopals.SchoofMemoCacheQuery
