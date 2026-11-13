import SEAObservationCacheWork

set_option autoImplicit false
set_option Elab.async false

/-! Paid literal exact-residue cache lookup. Every visited comparison,
iterator control and successful value copy is covered; missing keys retain
all spent work. The capacity is the original map length at this call. -/
namespace Cryptopals.SEAObservationCacheReadWork

open SEAObservationCacheWork SchoofCrtStepWork

structure Report where
  value : Option Int
  visited : Nat
  work : Nat

def administration (capacity : Nat) : Nat := 3*(2*(capacity.size+1)+1)^2+6

def run (key capacity : Nat) : Cache → Report
  | [] => ⟨none, 0, 1⟩
  | (old, value) :: rest =>
      let paid := charge old key + administration capacity
      if old = key then ⟨some value, 1, paid+charge value 0+3⟩ else
        let later := run key capacity rest
        ⟨later.value, later.visited+1, paid+later.work+2⟩

def budget (bits capacity length : Nat) : Nat :=
  length*((2*bits+1)^2+administration capacity+4)+(2*bits+1)^2+4

theorem computed_value (key capacity : Nat) (cache : Cache) :
    (run key capacity cache).value = lookup key cache := by
  induction cache with
  | nil => rfl
  | cons item rest ih =>
      obtain ⟨old, value⟩ := item
      simp only [run, lookup]
      split <;> simp_all

theorem visited_bound (key capacity : Nat) (cache : Cache) :
    (run key capacity cache).visited ≤ cache.length := by
  induction cache with
  | nil => exact Nat.le_refl _
  | cons item rest ih =>
      obtain ⟨old, value⟩ := item
      rw [run]
      split <;> dsimp only <;> simp only [List.length_cons] <;> omega

theorem found_entry (key capacity : Nat) (cache : Cache) (value : Int)
    (returned : (run key capacity cache).value = some value) : (key, value) ∈ cache := by
  induction cache with
  | nil => cases returned
  | cons item rest ih =>
      obtain ⟨old, previous⟩ := item
      rw [run] at returned
      split at returned
      · rename_i same
        have copied := Option.some.inj returned
        subst old
        subst previous
        exact List.mem_cons_self
      · exact List.mem_cons_of_mem _ (ih returned)

theorem none_iff (key capacity : Nat) (cache : Cache) :
    (run key capacity cache).value = none ↔ key ∉ keys cache := by
  rw [computed_value]
  induction cache with
  | nil => simp [lookup, keys]
  | cons item rest ih =>
      obtain ⟨old, value⟩ := item
      by_cases same : old = key
      · simp [lookup, keys, same]
      · simp only [lookup, same, ite_false, keys, List.map_cons, List.mem_cons, not_or]
        simpa only [keys, Ne.symm same, not_false_eq_true, true_and] using ih

theorem returned_width (key capacity : Nat) (cache : Cache) (bits : Nat)
    (bounded : ∀ item ∈ cache, item.2.natAbs.size ≤ bits) (value : Int)
    (returned : (run key capacity cache).value = some value) : value.natAbs.size ≤ bits :=
  bounded (key, value) (found_entry key capacity cache value returned)

theorem complete_cost (key capacity : Nat) (cache : Cache) (bits : Nat)
    (keyBits : key.size ≤ bits)
    (bounded : ∀ item ∈ cache, item.1.size ≤ bits ∧ item.2.natAbs.size ≤ bits) :
    (run key capacity cache).work ≤ budget bits capacity cache.length := by
  induction cache with
  | nil => simp only [run, budget, List.length_nil, Nat.zero_mul]; omega
  | cons item rest ih =>
      obtain ⟨old, value⟩ := item
      have row := bounded (old, value) List.mem_cons_self
      have compared := charge_bound (old : Int) key bits (by simpa only [Int.natAbs_natCast] using row.1)
        (by simpa only [Int.natAbs_natCast] using keyBits)
      have copied := charge_bound value 0 bits row.2 (by simp)
      have later := ih (fun item member => bounded item (List.mem_cons_of_mem _ member))
      rw [run]
      split <;> dsimp only <;> unfold budget at later ⊢ <;> simp only [List.length_cons, Nat.add_mul, Nat.one_mul] <;> omega

end Cryptopals.SEAObservationCacheReadWork
