import SEAControllerFallback
import SchoofCrtStepWork

set_option autoImplicit false

/-! The controller keeps the first nonzero singleton trace witness.
An existing witness is never replaced. The flag only enables an optional
fast attempt; accepted Atkin soundness has no supplied ordinariness premise. -/
namespace Cryptopals.SEAObservationOrdinaryWork

open SchoofCrtStepWork

abbrev Witness := Nat × Int

structure Report where
  value : Option Witness
  work : Nat

def compute (old : Option Witness) (ell : Nat) (candidates : List Int) : Report :=
  match old with
  | some witness => ⟨some witness, 1⟩
  | none =>
      let before := charge candidates.length 1 + 4
      if candidates.length = 1 then
        let first := candidates.head?.getD 0
        ⟨if first = 0 then none else some (ell, first), before + charge first 0 + 3⟩
      else ⟨none, before⟩

def Sound (actual : Int) : Option Witness → Prop
  | none => True
  | some (ell, value) => ell.Prime ∧ value = actual % (ell : Int) ∧ value ≠ 0

theorem preserve_existing (ell previous : Nat) (value : Int) (candidates : List Int) :
    compute (some (previous, value)) ell candidates = ⟨some (previous, value), 1⟩ := rfl

theorem first_witness (ell : Nat) (candidates : List Int) (witness : Witness)
    (returned : (compute none ell candidates).value = some witness) :
    candidates.length = 1 ∧ witness = (ell, candidates.head?.getD 0) ∧ witness.2 ≠ 0 := by
  unfold compute at returned
  dsimp only at returned
  split at returned
  · rename_i single
    split at returned
    · cases returned
    · rename_i nonzero
      have same := Option.some.inj returned
      exact ⟨single, same.symm, by simpa only [← same] using nonzero⟩
  · cases returned

theorem sound_preserved (actual : Int) (old : Option Witness) (ell : Nat) (candidates : List Int)
    (previous : Sound actual old) (prime : ell.Prime)
    (retained : actual % (ell : Int) ∈ candidates) :
    Sound actual (compute old ell candidates).value := by
  cases old with
  | some witness => exact previous
  | none =>
      cases found : (compute none ell candidates).value with
      | none => trivial
      | some witness =>
          obtain ⟨single, same, nonzero⟩ := first_witness ell candidates witness found
          obtain ⟨candidate, equals⟩ := List.length_eq_one_iff.mp single
          subst candidates
          have value := List.mem_singleton.mp retained
          rw [same]
          exact ⟨prime, by simpa using value.symm, by simpa only [same] using nonzero⟩

theorem nonzero_trace (actual : Int) (ell : Nat) (value : Int)
    (sound : Sound actual (some (ell, value))) : actual ≠ 0 := by
  intro zero
  apply sound.2.2
  simpa [zero] using sound.2.1

theorem zero_trace_keeps_none (ell : Nat) (candidates : List Int) (prime : ell.Prime)
    (retained : (0 : Int) ∈ candidates) :
    (compute none ell candidates).value = none := by
  have good := sound_preserved 0 none ell candidates trivial prime (by simpa using retained)
  cases found : (compute none ell candidates).value with
  | none => rfl
  | some witness =>
      rw [found] at good
      exact False.elim ((nonzero_trace 0 witness.1 witness.2 good) rfl)

def budget (bits : Nat) : Nat := 2 * (2 * bits + 1)^2 + 7

theorem complete_cost (old : Option Witness) (ell bits : Nat) (candidates : List Int)
    (lengthBound : candidates.length.size ≤ bits) (oneBound : (1 : Nat).size ≤ bits)
    (bounded : ∀ candidate ∈ candidates, candidate.natAbs.size ≤ bits) :
    (compute old ell candidates).work ≤ budget bits := by
  have first := charge_bound (candidates.length : Int) 1 bits
    (by simpa only [Int.natAbs_natCast] using lengthBound)
    (by change (1 : Nat).size ≤ bits; exact oneBound)
  have head : (candidates.head?.getD 0).natAbs.size ≤ bits := by
    cases candidates with
    | nil => simp
    | cons candidate rest =>
        simpa only [List.head?_cons, Option.getD_some] using bounded candidate List.mem_cons_self
  have second := charge_bound (candidates.head?.getD 0) 0 bits head (by simp)
  cases old with
  | some witness => simp only [compute]; unfold budget; omega
  | none =>
      unfold compute
      dsimp only
      split <;> dsimp only <;> unfold budget <;> omega

end Cryptopals.SEAObservationOrdinaryWork
