import Mathlib.FieldTheory.Finite.Basic
import Mathlib.Data.ZMod.Basic

set_option autoImplicit false

namespace Cryptopals.TonelliNonresidueSearch66

/-- The first nonresidue scanned from 2 has an integer representative below
    the prime. Every earlier tested representative is a square. -/
theorem first_nonresidue (p : Nat) [Fact p.Prime] (oddPrime : p ≠ 2) :
    ∃ candidate : Nat,
      2 ≤ candidate ∧ candidate < p ∧
      (¬∃ root : ZMod p, root * root = (candidate : ZMod p)) ∧
      (∀ earlier : Nat, 2 ≤ earlier → earlier < candidate →
        ∃ root : ZMod p, root * root = (earlier : ZMod p)) ∧
      candidate - 1 ≤ p - 2 := by
  classical
  have pPositive : 0 < p := (Fact.out : p.Prime).pos
  have pAtLeastThree : 3 ≤ p := by
    have primeBound : 2 ≤ p := (Fact.out : p.Prime).two_le
    omega
  have charNotTwo : ringChar (ZMod p) ≠ 2 := by
    rw [ZMod.ringChar_zmod_n]
    exact oddPrime
  obtain ⟨value, nonsquare⟩ :=
    (FiniteField.exists_nonsquare charNotTwo :
      ∃ value : ZMod p, ¬IsSquare value)
  have nonsquareWitness : ¬∃ root : ZMod p, root * root = value := by
    rintro ⟨root, square⟩
    exact nonsquare ⟨root, square.symm⟩
  have valueNotZero : value ≠ 0 := by
    intro zero
    exact nonsquareWitness ⟨0, by simp [zero]⟩
  have valueNotOne : value ≠ 1 := by
    intro one
    exact nonsquareWitness ⟨1, by simp [one]⟩
  have castValue : ((value.val : Nat) : ZMod p) = value :=
    ZMod.natCast_zmod_val value
  have lower : 2 ≤ value.val := by
    by_contra notLower
    have cases : value.val = 0 ∨ value.val = 1 := by omega
    rcases cases with zero | one
    · exact valueNotZero (by calc
        value = (value.val : ZMod p) := castValue.symm
        _ = 0 := by simp [zero])
    · exact valueNotOne (by calc
        value = (value.val : ZMod p) := castValue.symm
        _ = 1 := by simp [one])
  have upper : value.val < p := ZMod.val_lt value
  let property : Nat → Prop := fun candidate =>
    2 ≤ candidate ∧ candidate < p ∧
      ¬∃ root : ZMod p, root * root = (candidate : ZMod p)
  have existsCandidate : ∃ candidate, property candidate := by
    refine ⟨value.val, lower, upper, ?_⟩
    simpa only [castValue] using nonsquareWitness
  let candidate := Nat.find existsCandidate
  obtain ⟨candidateLower, candidateUpper, candidateNonresidue⟩ :
      property candidate := Nat.find_spec existsCandidate
  refine ⟨candidate, candidateLower, candidateUpper, candidateNonresidue,
    ?_, by omega⟩
  intro earlier earlierLower earlierBelow
  by_contra noRoot
  exact (Nat.find_min existsCandidate earlierBelow)
    ⟨earlierLower, by omega, noRoot⟩

/-- A budget of `p-2` attempted values suffices for the finite scan. -/
theorem sufficient_budget (p : Nat) [Fact p.Prime] (oddPrime : p ≠ 2)
    (budget : Nat) (enough : p - 2 ≤ budget) :
    ∃ candidate : Nat,
      2 ≤ candidate ∧ candidate < p ∧
      (¬∃ root : ZMod p, root * root = (candidate : ZMod p)) ∧
      candidate - 1 ≤ budget := by
  obtain ⟨candidate, lower, upper, nonsquare, _, attempts⟩ :=
    first_nonresidue p oddPrime
  exact ⟨candidate, lower, upper, nonsquare, by omega⟩

end Cryptopals.TonelliNonresidueSearch66
