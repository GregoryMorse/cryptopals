import BoundedTableInsertion

set_option autoImplicit false

/-! Count every occupied, empty and successful-key slot read in the bounded
linear probes. No average-case hash distribution is assumed. -/
namespace Cryptopals.BoundedProbeCounts

open Cryptopals.Fault66ProbeMap

def lookupCount {K : Type*} [DecidableEq K] (capacity : Nat)
    (slots : Slots K capacity) (hash : K → ZMod capacity) (key : K) : Nat → Nat → Option Nat × Nat
  | 0, _ => (none, 0)
  | fuel + 1, offset =>
      match slots (hash key + offset) with
      | none => (none, 1)
      | some (stored, index) =>
          if stored = key then (some index, 1)
          else let later := lookupCount capacity slots hash key fuel (offset + 1)
               (later.1, later.2 + 1)

def insertCount {K : Type*} [DecidableEq K] (capacity : Nat)
    (slots : Slots K capacity) (hash : K → ZMod capacity) (key : K) :
    Nat → Nat → Option (Nat ⊕ Nat) × Nat
  | 0, _ => (none, 0)
  | fuel + 1, offset =>
      match slots (hash key + offset) with
      | none => (some (.inr offset), 1)
      | some (stored, index) =>
          if stored = key then (some (.inl index), 1)
          else let later := insertCount capacity slots hash key fuel (offset + 1)
               (later.1, later.2 + 1)

theorem lookup_count_result {K : Type*} [DecidableEq K] (capacity : Nat)
    (slots : Slots K capacity) (hash : K → ZMod capacity) (key : K) (fuel offset : Nat) :
    (lookupCount capacity slots hash key fuel offset).1 = scan capacity slots hash key fuel offset := by
  induction fuel generalizing offset with
  | zero => rfl
  | succ fuel ih =>
      cases current : slots (hash key + offset) with
      | none => simp only [lookupCount, scan, current]
      | some entry =>
          obtain ⟨stored, index⟩ := entry
          by_cases same : stored = key <;> simp only [lookupCount, scan, current, same, ite_true, ite_false]
          exact ih (offset + 1)

theorem insert_count_result {K : Type*} [DecidableEq K] (capacity : Nat)
    (slots : Slots K capacity) (hash : K → ZMod capacity) (key : K) (fuel offset : Nat) :
    (insertCount capacity slots hash key fuel offset).1 = insertSearch capacity slots hash key fuel offset := by
  induction fuel generalizing offset with
  | zero => rfl
  | succ fuel ih =>
      cases current : slots (hash key + offset) with
      | none => simp only [insertCount, insertSearch, current]
      | some entry =>
          obtain ⟨stored, index⟩ := entry
          by_cases same : stored = key <;> simp only [insertCount, insertSearch, current, same, ite_true, ite_false]
          exact ih (offset + 1)

theorem lookup_probe_bound {K : Type*} [DecidableEq K] (capacity : Nat)
    (slots : Slots K capacity) (hash : K → ZMod capacity) (key : K) (fuel offset : Nat) :
    (lookupCount capacity slots hash key fuel offset).2 ≤ fuel := by
  induction fuel generalizing offset with
  | zero => exact le_refl _
  | succ fuel ih =>
      simp only [lookupCount]
      split
      · dsimp only; omega
      · split
        · dsimp only; omega
        · exact Nat.add_le_add_right (ih (offset + 1)) 1

theorem insert_probe_bound {K : Type*} [DecidableEq K] (capacity : Nat)
    (slots : Slots K capacity) (hash : K → ZMod capacity) (key : K) (fuel offset : Nat) :
    (insertCount capacity slots hash key fuel offset).2 ≤ fuel := by
  induction fuel generalizing offset with
  | zero => exact le_refl _
  | succ fuel ih =>
      simp only [insertCount]
      split
      · dsimp only; omega
      · split
        · dsimp only; omega
        · exact Nat.add_le_add_right (ih (offset + 1)) 1

theorem insert_exhaustion_counts_all {K : Type*} [DecidableEq K] (capacity : Nat)
    (slots : Slots K capacity) (hash : K → ZMod capacity) (key : K) (fuel offset : Nat)
    (exhausted : (insertCount capacity slots hash key fuel offset).1 = none) :
    (insertCount capacity slots hash key fuel offset).2 = fuel := by
  induction fuel generalizing offset with
  | zero => rfl
  | succ fuel ih =>
      simp only [insertCount] at exhausted ⊢
      split at exhausted
      · contradiction
      next entry =>
        split at exhausted
        · contradiction
        next different =>
          simp only [different, ite_false]
          exact congrArg (fun count => count + 1) (ih (offset + 1) exhausted)

theorem lookup_positive {K : Type*} [DecidableEq K] (capacity : Nat)
    (slots : Slots K capacity) (hash : K → ZMod capacity) (key : K) (fuel offset : Nat)
    (positive : 0 < fuel) : 0 < (lookupCount capacity slots hash key fuel offset).2 := by
  obtain ⟨fuel, rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by omega : fuel ≠ 0)
  simp only [lookupCount]
  split
  · dsimp only; omega
  · split <;> dsimp only <;> omega

theorem insert_positive {K : Type*} [DecidableEq K] (capacity : Nat)
    (slots : Slots K capacity) (hash : K → ZMod capacity) (key : K) (fuel offset : Nat)
    (positive : 0 < fuel) : 0 < (insertCount capacity slots hash key fuel offset).2 := by
  obtain ⟨fuel, rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by omega : fuel ≠ 0)
  simp only [insertCount]
  split
  · dsimp only; omega
  · split <;> dsimp only <;> omega

end Cryptopals.BoundedProbeCounts
