import SEAEtaAssembledMonic

set_option autoImplicit false

/-! Literal shape of the eta fiber passed from the source row generator
to the Atkin equal-factor-degree guard. -/
namespace Cryptopals.SEAEtaHostShape

open SEAEtaHostFiberBridge SEAEtaHostSpecialize
open SEAEtaRelationSpecialization

theorem integer_top_cell (ell : Nat) (coeff : Nat → Nat → Int)
    (base : coeff 0 0 = 1) :
    integerRow ell coeff 0 0 = 1 := by
  simp [integerRow, width, SEAEtaJExtraction.extractedPrefix,
    SEAEtaJTriangular.normalizedPolynomialCell, base]

theorem specialized_length (p ell : Nat)
    (coeff : Nat → Nat → Int) (j : Int) :
    (specializeRows p j
      (storedRows (ell + 1) (sourceWidth ell)
        (integerRow ell coeff))).length = ell + 2 := by
  simp [specializeRows, storedRows, sourceRows]

theorem specialized_last (p ell : Nat) [Fact (Nat.Prime p)]
    (coeff : Nat → Nat → Int) (j : Int)
    (base : coeff 0 0 = 1) :
    (specializeRows p j
      (storedRows (ell + 1) (sourceWidth ell)
        (integerRow ell coeff)))[ell + 1]? = some 1 := by
  simp only [specializeRows, storedRows, List.map_map,
    List.getElem?_map, sourceRows, List.getElem?_ofFn]
  simp [sourceWidth, integer_top_cell ell coeff base]
  rw [List.rdropWhile_singleton]
  simp [specializeRow]
  have hp : (1 : Int) < p := by
    exact_mod_cast (Fact.out : Nat.Prime p).one_lt
  exact Int.emod_eq_of_lt (by omega) hp

end Cryptopals.SEAEtaHostShape
