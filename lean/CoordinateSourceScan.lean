import CyclicCoordinateEnumeration
import CanonicalRootSource

set_option autoImplicit false

/-! The actual monotone coordinate cursor returns the first accepted
payload and the next cursor. Finite work, exact exhaustion and canonical
field coverage are independent of the supplied mathematical predicate. -/
namespace Cryptopals.CoordinateSourceScan

def scan {α : Type*} (test : Nat → Option α) : Nat → Nat → Option (α × Nat) × Nat
  | 0, _ => (none, 0)
  | fuel + 1, start =>
      match test start with
      | some value => (some (value, start + 1), 1)
      | none =>
          let later := scan test fuel (start + 1)
          (later.1, later.2 + 1)

theorem scan_result {α : Type*} (test : Nat → Option α) (fuel start : Nat) :
    (scan test fuel start).1 = (List.range' start fuel).findSome?
      (fun coordinate => (test coordinate).map (fun value => (value, coordinate + 1))) := by
  induction fuel generalizing start with
  | zero => rfl
  | succ fuel ih =>
      cases found : test start <;> simp [scan, found, List.range'_succ, ih]

theorem scan_count_le {α : Type*} (test : Nat → Option α) (fuel start : Nat) :
    (scan test fuel start).2 ≤ fuel := by
  induction fuel generalizing start with
  | zero => exact le_refl _
  | succ fuel ih =>
      cases found : test start with
      | none => simpa only [scan, found] using Nat.add_le_add_right (ih (start + 1)) 1
      | some value => simp only [scan, found]; omega

theorem success_details {α : Type*} (test : Nat → Option α) (fuel start : Nat) (value : α) (next : Nat)
    (found : (scan test fuel start).1 = some (value, next)) :
    ∃ offset < fuel, test (start + offset) = some value ∧ next = start + offset + 1 ∧
      (scan test fuel start).2 = offset + 1 ∧ ∀ prior < offset, test (start + prior) = none := by
  induction fuel generalizing start with
  | zero => cases found
  | succ fuel ih =>
      cases current : test start with
      | some answer =>
          have same : (answer, start + 1) = (value, next) := Option.some.inj (by simpa only [scan, current] using found)
          obtain ⟨rfl, rfl⟩ := Prod.mk.inj same
          exact ⟨0, by omega, by simpa only [Nat.add_zero] using current, by omega,
            by simp only [scan, current], by intro prior before; omega⟩
      | none =>
          have later : (scan test fuel (start + 1)).1 = some (value, next) := by
            simpa only [scan, current] using found
          obtain ⟨offset, before, accepted, cursor, count, earlier⟩ := ih (start + 1) later
          refine ⟨offset + 1, by omega, ?_, by omega, ?_, ?_⟩
          · simpa only [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using accepted
          · simp only [scan, current]
            omega
          · intro prior priorBefore
            by_cases zero : prior = 0
            · simpa only [zero, Nat.add_zero] using current
            · obtain ⟨previous, rfl⟩ := Nat.exists_eq_succ_of_ne_zero zero
              have small : previous < offset := by omega
              simpa only [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using earlier previous small

theorem success_cursor_bounds {α : Type*} (test : Nat → Option α) (fuel start : Nat) (value : α) (next : Nat)
    (found : (scan test fuel start).1 = some (value, next)) :
    start < next ∧ next ≤ start + fuel ∧ (scan test fuel start).2 = next - start := by
  obtain ⟨offset, before, _, cursor, count, _⟩ := success_details test fuel start value next found
  omega

theorem none_iff {α : Type*} (test : Nat → Option α) (fuel start : Nat) :
    (scan test fuel start).1 = none ↔ ∀ offset < fuel, test (start + offset) = none := by
  constructor
  · intro absent
    induction fuel generalizing start with
    | zero => intro offset before; omega
    | succ fuel ih =>
        cases current : test start with
        | some value => simp only [scan, current] at absent; cases absent
        | none =>
            have later : (scan test fuel (start + 1)).1 = none := by simpa only [scan, current] using absent
            intro offset before
            by_cases zero : offset = 0
            · simpa only [zero, Nat.add_zero] using current
            · obtain ⟨previous, rfl⟩ := Nat.exists_eq_succ_of_ne_zero zero
              simpa only [Nat.add_assoc, Nat.add_comm, Nat.add_left_comm] using ih (start + 1) later previous (by omega)
  · intro rejected
    cases found : (scan test fuel start).1 with
    | none => rfl
    | some result =>
        obtain ⟨value, next⟩ := result
        obtain ⟨offset, before, accepted, _⟩ := success_details test fuel start value next found
        rw [rejected offset before] at accepted
        cases accepted

theorem exhaustion_count {α : Type*} (test : Nat → Option α) (fuel start : Nat)
    (absent : (scan test fuel start).1 = none) : (scan test fuel start).2 = fuel := by
  induction fuel generalizing start with
  | zero => rfl
  | succ fuel ih =>
      cases current : test start with
      | some value => simp only [scan, current] at absent; cases absent
      | none =>
          have later : (scan test fuel (start + 1)).1 = none := by simpa only [scan, current] using absent
          simpa only [scan, current] using congrArg (fun count => count + 1) (ih (start + 1) later)

theorem canonical_coverage {α : Type*} (field start target : Nat) (test : Nat → Option α)
    (positive : 0 < field) (within : target < field) (value : α) (accepted : test target = some value) :
    (scan (fun coordinate => test (coordinate % field)) field start).1 ≠ none := by
  intro absent
  have rejected := (none_iff _ field start).1 absent
  obtain ⟨offset, hits⟩ := Cryptopals.CyclicCoordinateEnumeration.offset_within_and_hits field start target positive within
  have noHit := rejected (Cryptopals.CyclicCoordinateEnumeration.offsetFor field start target) offset
  rw [hits, accepted] at noHit
  cases noHit

theorem complete_field_scan {α : Type*} (field start : Nat) (test : Nat → Option α) (positive : 0 < field) :
    (scan (fun coordinate => test (coordinate % field)) field start).1 = none ↔
      ∀ target < field, test target = none := by
  constructor
  · intro absent target within
    cases found : test target with
    | none => rfl
    | some value => exact (canonical_coverage field start target test positive within value found absent).elim
  · intro rejected
    apply (none_iff _ field start).2
    intro offset _
    exact rejected _ (Nat.mod_lt _ positive)

end Cryptopals.CoordinateSourceScan
