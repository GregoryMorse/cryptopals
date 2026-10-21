import SEAComplexCurveMapCompatibility

import Mathlib.Tactic

set_option autoImplicit false

/-! The existing source-to-quotient elliptic-point map factors through the
proved indexed torus group isomorphism. It therefore preserves addition
and has exactly the already identified cyclic kernel of order ell. -/
namespace Cryptopals.SEAComplexIndexedIsogenyAddition

open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexAllQuotientPeriods
open SEAComplexCurveKernel
open SEAComplexAllDiscriminant
open SEAComplexAnalyticPointCompatibility
open SEAComplexIndexedAddition
open SEAComplexCurveMapCompatibility

theorem indexed_elliptic_point_factorization (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q : ComplexTorus τ) :
    indexedEllipticPointMap τ ell prime index q =
      quotientTorusPoint τ ell index
        (superToPeriod τ ell prime index
          (indexedTorusProjection τ ell prime index q)) := by
  exact quotient_curve_point_compatibility τ ell prime index
    (indexedTorusProjection τ ell prime index q)

theorem indexed_elliptic_point_add (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q r : ComplexTorus τ) :
    indexedEllipticPointMap τ ell prime index (q + r) =
      indexedEllipticPointMap τ ell prime index q +
        indexedEllipticPointMap τ ell prime index r := by
  calc
    indexedEllipticPointMap τ ell prime index (q + r) =
        quotientTorusPoint τ ell index
          (superToPeriod τ ell prime index
            (indexedTorusProjection τ ell prime index (q + r))) :=
      indexed_elliptic_point_factorization τ ell prime index (q + r)
    _ = quotientTorusPoint τ ell index
          (superToPeriod τ ell prime index
              (indexedTorusProjection τ ell prime index q) +
            superToPeriod τ ell prime index
              (indexedTorusProjection τ ell prime index r)) := by
        rw [map_add, map_add]
    _ = quotientTorusPoint τ ell index
          (superToPeriod τ ell prime index
            (indexedTorusProjection τ ell prime index q)) +
          quotientTorusPoint τ ell index
            (superToPeriod τ ell prime index
              (indexedTorusProjection τ ell prime index r)) :=
        quotient_torus_add τ ell index _ _
    _ = indexedEllipticPointMap τ ell prime index q +
          indexedEllipticPointMap τ ell prime index r := by
        rw [← indexed_elliptic_point_factorization τ ell prime index q,
          ← indexed_elliptic_point_factorization τ ell prime index r]

end Cryptopals.SEAComplexIndexedIsogenyAddition
