import SEAPrimeProjectiveMatrixAction
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Frobenius.Torsion

set_option autoImplicit false

/-! Uniform auxiliary-prime determinant of the actual finite-field
Frobenius action.  Weil pairing and degree computations are proved in the
vendored Tau Ceti development.  This module transports their result into
the same two-by-two matrix interface used by the SEA Atkin branch. -/
namespace Cryptopals.SEAPrimeActualDeterminant

open scoped Matrix
open WeierstrassCurve WeierstrassCurve.Affine

theorem determinant_eq_linearMap_det_of_represents
    (ell : Nat) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (f : G →ₗ[ZMod ell] G)
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (represents : ∀ point,
      coordinates (f point) = M *ᵥ coordinates point) :
    M.det = LinearMap.det f := by
  have maps : Matrix.toLin' M =
      coordinates.toLinearMap.comp
        (f.comp coordinates.symm.toLinearMap) := by
    apply LinearMap.ext
    intro v
    have h := represents (coordinates.symm v)
    simpa using h.symm
  calc
    M.det = LinearMap.det (Matrix.toLin' M) := by simp
    _ = LinearMap.det
        (coordinates.toLinearMap.comp
          (f.comp coordinates.symm.toLinearMap)) := by rw [maps]
    _ = LinearMap.det f := LinearMap.det_conj f coordinates

/-- In every characteristic coprime to the auxiliary prime, the actual
geometric q-Frobenius has determinant q on ell-torsion.  The chosen
coordinates only change its matrix by conjugation. -/
theorem actual_frobenius_matrix_det_eq_field_card
    {F K : Type*} [Field F] [Field K] [Algebra F K]
    [DecidableEq K] [Finite F] [IsSepClosed K]
    (W : WeierstrassCurve.Affine F) [W.IsElliptic]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    (hEll : (ell : K) ≠ 0)
    (coordinates : AddSubgroup.torsionBy
      ((W⁄K).toAffine.Point) (ell : ℤ) ≃ₗ[ZMod ell]
        (Fin 2 → ZMod ell))
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (represents : ∀ point,
      coordinates
        ((TauCeti.Isogeny.Hom.ofIsogeny
          (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell
            point) = M *ᵥ coordinates point) :
    M.det = (Nat.card F : ZMod ell) := by
  have det := determinant_eq_linearMap_det_of_represents ell coordinates
    ((TauCeti.Isogeny.Hom.ofIsogeny
      (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell)
    M represents
  rw [det]
  exact TauCeti.Isogeny.Hom.det_torsionLinearMap_ofIsogeny_baseChangeFrobenius
    W hEll

end Cryptopals.SEAPrimeActualDeterminant
