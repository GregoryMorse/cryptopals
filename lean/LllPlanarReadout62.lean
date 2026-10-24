import Mathlib.Data.Int.ModEq
import Mathlib.Tactic

set_option autoImplicit false

/-! Integer arithmetic of an oriented planar lattice readout. The basis
coordinates are (q,0) and (-d,q). This is a deterministic algebraic statement:
it neither assumes that an arbitrary reduced basis exposes a suitable row
nor introduces a distribution or public verification predicate. -/
namespace Cryptopals.LllPlanarReadout62

def horizontal (q d axis direction : Int) : Int := axis * q - direction * d
def vertical (q direction : Int) : Int := direction * q
def readout (q x y : Int) : Int := (if 0 < y then -x else x) % q

theorem vertical_unit (q direction : Int) (positive : 0 < q)
    (guard : |vertical q direction| = q) : direction = 1 ∨ direction = -1 := by
  have product : |direction| * q = 1 * q := by
    simpa only [vertical, abs_mul, abs_of_pos positive, one_mul] using guard
  have unit : |direction| = 1 := mul_right_cancel₀ (ne_of_gt positive) product
  rcases le_total 0 direction with nonnegative | nonpositive
  · exact Or.inl (by rwa [abs_of_nonneg nonnegative] at unit)
  · exact Or.inr (by rw [abs_of_nonpos nonpositive] at unit; omega)

theorem positive_readout (q d axis : Int) (positive : 0 < q) :
    readout q (horizontal q d axis 1) (vertical q 1) = d % q := by
  have oriented : -horizontal q d axis 1 = d - axis * q := by
    dsimp [horizontal]
    ring
  simp [readout, vertical, positive, oriented, Int.sub_emod]

theorem negative_readout (q d axis : Int) (positive : 0 < q) :
    readout q (horizontal q d axis (-1)) (vertical q (-1)) = d % q := by
  have direction : ¬0 < vertical q (-1) := by dsimp [vertical]; omega
  have oriented : horizontal q d axis (-1) = axis * q + d := by
    dsimp [horizontal]
    ring
  simp [readout, direction, oriented, Int.add_emod]

theorem guarded_readout (q d axis direction : Int) (positive : 0 < q)
    (guard : |vertical q direction| = q) :
    readout q (horizontal q d axis direction) (vertical q direction) = d % q := by
  rcases vertical_unit q direction positive guard with same | same
  · rw [same]
    exact positive_readout q d axis positive
  · rw [same]
    exact negative_readout q d axis positive

theorem guarded_canonical_readout (q d axis direction : Int) (positive : 0 < q)
    (lower : 0 ≤ d) (upper : d < q) (guard : |vertical q direction| = q) :
    readout q (horizontal q d axis direction) (vertical q direction) = d := by
  rw [guarded_readout q d axis direction positive guard, Int.emod_eq_of_lt lower upper]

end Cryptopals.LllPlanarReadout62
