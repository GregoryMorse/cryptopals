import Solution8_60
import Lean.Elab.Tactic.Omega

set_option autoImplicit false

/-! An odd-order residue may leave a base-coordinate sign pair ambiguous.
One parity observation separates every canonical sign pair of odd order. -/
namespace Cryptopals.CrossOrderSignSeparation

open Cryptopals.MontgomeryTwist

theorem opposite_parities (order secret : Nat) (odd : order % 2 = 1)
    (within : secret < order) :
    secret % 2 ≠ (order-secret) % 2 := by omega

theorem parity_identifies (order secret candidate : Nat) (odd : order % 2 = 1)
    (within : secret < order) (candidateWithin : candidate < order)
    (signClass : sameSignClass order secret candidate)
    (parity : candidate % 2 = secret % 2) : candidate = secret := by
  rcases signClass with same | opposite
  · exact same
  · subst candidate
    by_cases zero : secret = 0
    · omega
    · have different := opposite_parities order secret odd within
      exact (different parity.symm).elim

def select (order candidate observedParity : Nat) : Option Nat :=
  if candidate % 2 = observedParity then some candidate
  else if (order-candidate) % 2 = observedParity then some (order-candidate)
  else none

theorem select_recovers (order secret candidate : Nat) (odd : order % 2 = 1)
    (within : secret < order) (candidateWithin : candidate < order)
    (signClass : sameSignClass order secret candidate) :
    select order candidate (secret % 2) = some secret := by
  rcases signClass with same | opposite
  · simp only [select, same, ite_true]
  · subst candidate
    by_cases zero : secret = 0
    · omega
    · have different := opposite_parities order secret odd within
      have returnValue : order-(order-secret) = secret := by omega
      simp only [select, Ne.symm different, returnValue, ite_true, ite_false]

theorem odd_residue_ambiguity (order residuePeriod : Nat)
    (orderOdd : order % 2 = 1) (periodOdd : residuePeriod % 2 = 1)
    (smaller : residuePeriod < order) :
    let left := (order-residuePeriod)/2
    let right := order-left
    0 < left ∧ left < order ∧ right < order ∧ left ≠ right ∧
      sameSignClass order left right ∧ left % residuePeriod = right % residuePeriod := by
  dsimp only
  have difference : order-(order-residuePeriod)/2 = (order-residuePeriod)/2+residuePeriod := by omega
  refine ⟨by omega, by omega, by omega, by omega, Or.inr rfl, ?_⟩
  rw [difference, Nat.add_mod]
  simp

theorem published_ambiguous_pair :
    let order := 29246302889428143187362802287225875743
    let period := 37220200115549684379403037
    let left := 14623151444695461493623626301423236353
    let right := 14623151444732681693739175985802639390
    0 < left ∧ left < order ∧ right < order ∧ left ≠ right ∧
      sameSignClass order left right ∧ left % period = right % period ∧ left % 2 ≠ right % 2 := by
  dsimp [sameSignClass]
  decide

end Cryptopals.CrossOrderSignSeparation
