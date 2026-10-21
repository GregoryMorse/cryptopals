import GF128Bit
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.Field.ZMod

/-! The seventeen low polynomial bits selected by Challenge 65 are
independent linear coordinate functionals. -/
namespace Cryptopals.GCMLengthExtension

def lowCoordinate (i : Fin 17) (word : BitVec 128) : ZMod 2 :=
  if word.getLsbD i.val then 1 else 0

def coordinateWord (i : Fin 17) : BitVec 128 := 1 <<< i.val

theorem lowCoordinate_basis_all :
    ∀ i j : Fin 17,
      lowCoordinate i (coordinateWord j) = if i = j then 1 else 0 := by
  decide +kernel

theorem lowCoordinate_basis (i j : Fin 17) :
    lowCoordinate i (coordinateWord j) = if i = j then 1 else 0 :=
  lowCoordinate_basis_all i j

def coordinateCombination (coefficients : Fin 17 → ZMod 2)
    (word : BitVec 128) : ZMod 2 :=
  ∑ i : Fin 17, coefficients i * lowCoordinate i word

theorem coordinateCombination_basis (coefficients : Fin 17 → ZMod 2)
    (j : Fin 17) :
    coordinateCombination coefficients (coordinateWord j) = coefficients j := by
  classical
  simp [coordinateCombination, lowCoordinate_basis]

theorem lowCoordinates_independent
    (coefficients : Fin 17 → ZMod 2)
    (vanishes : ∀ word, coordinateCombination coefficients word = 0) :
    ∀ i, coefficients i = 0 := by
  intro i
  have h := vanishes (coordinateWord i)
  rwa [coordinateCombination_basis] at h

end Cryptopals.GCMLengthExtension
