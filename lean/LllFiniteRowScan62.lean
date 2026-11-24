import LllPlanarReadout62
import Mathlib.Data.Finset.Basic

set_option autoImplicit false

/-! Finite row scanning for an integer basis with two sentinel coordinates.
All rows are considered; no first-row or direction-gap hypothesis is used. -/
namespace Cryptopals.LllFiniteRowScan62

def rowCandidate {n : Nat} (q : Int) (row : Fin (n + 2) → Int) : Option Int :=
  if (row (Fin.natAdd n (1 : Fin 2))).natAbs = q.natAbs then
    some (LllPlanarReadout62.readout q
      (row (Fin.natAdd n (0 : Fin 2)))
      (row (Fin.natAdd n (1 : Fin 2))))
  else none

theorem positive_signed_row_candidate {n : Nat} (q d : Int)
    (row : Fin (n + 2) → Int) (positive : 0 < q)
    (lower : 0 ≤ d) (upper : d < q)
    (middle : row (Fin.natAdd n (0 : Fin 2)) = -d)
    (last : row (Fin.natAdd n (1 : Fin 2)) = q) :
    rowCandidate q row = some d := by
  simp [rowCandidate, last, middle, LllPlanarReadout62.readout,
    positive, Int.emod_eq_of_lt lower upper]

theorem negative_signed_row_candidate {n : Nat} (q d : Int)
    (row : Fin (n + 2) → Int) (positive : 0 < q)
    (lower : 0 ≤ d) (upper : d < q)
    (middle : row (Fin.natAdd n (0 : Fin 2)) = d)
    (last : row (Fin.natAdd n (1 : Fin 2)) = -q) :
    rowCandidate q row = some d := by
  have nonnegative : ¬q < 0 := not_lt.mpr (le_of_lt positive)
  simp [rowCandidate, last, middle, LllPlanarReadout62.readout,
    nonnegative, Int.emod_eq_of_lt lower upper]

def checkedRow {n : Nat} (q : Int) (basis : Fin (n + 2) → Fin (n + 2) → Int)
    (publicCheck : Int → Bool) (index : Fin (n + 2)) : Option Int :=
  match rowCandidate q (basis index) with
  | some candidate => if publicCheck candidate then some candidate else none
  | none => none

def firstVerified {n : Nat} (q : Int) (basis : Fin (n + 2) → Fin (n + 2) → Int)
    (publicCheck : Int → Bool) : Option Int :=
  (List.finRange (n + 2)).findSome? (checkedRow q basis publicCheck)

theorem checked_row_sound {n : Nat} (q candidate : Int)
    (basis : Fin (n + 2) → Fin (n + 2) → Int)
    (publicCheck : Int → Bool) (index : Fin (n + 2))
    (found : checkedRow q basis publicCheck index = some candidate) :
    publicCheck candidate = true := by
  unfold checkedRow at found
  split at found
  · rename_i proposed rowEq
    by_cases accepted : publicCheck proposed = true
    · simp only [accepted, ite_true, Option.some.injEq] at found
      subst candidate
      exact accepted
    · simp only [Bool.not_eq_true] at accepted
      simp [accepted] at found
  · simp at found

theorem first_verified_sound {n : Nat} (q candidate : Int)
    (basis : Fin (n + 2) → Fin (n + 2) → Int)
    (publicCheck : Int → Bool)
    (found : firstVerified q basis publicCheck = some candidate) :
    publicCheck candidate = true := by
  unfold firstVerified at found
  obtain ⟨index, _, checked⟩ := List.exists_of_findSome?_eq_some found
  exact checked_row_sound q candidate basis publicCheck index checked

theorem first_verified_isSome_of_row {n : Nat} (q candidate : Int)
    (basis : Fin (n + 2) → Fin (n + 2) → Int)
    (publicCheck : Int → Bool) (index : Fin (n + 2))
    (candidateAt : rowCandidate q (basis index) = some candidate)
    (accepted : publicCheck candidate = true) :
    (firstVerified q basis publicCheck).isSome := by
  unfold firstVerified
  apply List.findSome?_isSome_iff.mpr
  refine ⟨index, by simp, ?_⟩
  simp [checkedRow, candidateAt, accepted]

theorem first_verified_eq_some_of_row {n : Nat} (q candidate : Int)
    (basis : Fin (n + 2) → Fin (n + 2) → Int)
    (publicCheck : Int → Bool) (index : Fin (n + 2))
    (candidateAt : rowCandidate q (basis index) = some candidate)
    (accepted : publicCheck candidate = true)
    (unique : ∀ proposed, publicCheck proposed = true → proposed = candidate) :
    firstVerified q basis publicCheck = some candidate := by
  have nonempty := first_verified_isSome_of_row q candidate basis publicCheck index
    candidateAt accepted
  cases result : firstVerified q basis publicCheck with
  | none => simp [result] at nonempty
  | some proposed =>
      have acceptedProposed := first_verified_sound q proposed basis publicCheck result
      exact congrArg some (unique proposed acceptedProposed)

end Cryptopals.LllFiniteRowScan62
