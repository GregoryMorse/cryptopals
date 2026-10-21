import SEAPrimeActualTrace

set_option autoImplicit false

/-! Every chosen prime-torsion basis determines a concrete two-by-two
matrix of the actual q-Frobenius. This constructs the representation
premise used by the arbitrary-prime Atkin trace bridge. -/
namespace Cryptopals.SEAPrimeFrobeniusBasisMatrix

open WeierstrassCurve WeierstrassCurve.Affine
open scoped Matrix

theorem prime_field_card_nonzero
    (p ell : Nat) [Fact (Nat.Prime p)] [Fact (Nat.Prime ell)]
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (hEll : (ell : K) ≠ 0) :
    (Nat.card (ZMod p) : ZMod ell) ≠ 0 := by
  have distinct : p ≠ ell := by
    intro same
    subst ell
    have : CharP K p := by
      rw [← Algebra.charP_iff (ZMod p) K p]
      exact ZMod.charP p
    exact hEll (CharP.cast_eq_zero K p)
  have card : Nat.card (ZMod p) = p := by
    simpa only [Nat.card_eq_fintype_card] using ZMod.card p
  rw [card]
  intro zero
  have divides : ell ∣ p := (ZMod.natCast_eq_zero_iff p ell).mp zero
  exact distinct ((Nat.prime_dvd_prime_iff_eq
    (Fact.out : Nat.Prime ell) (Fact.out : Nat.Prime p)).mp divides).symm

noncomputable def actualMatrix
    {F K : Type*} [Field F] [Field K] [Algebra F K]
    [DecidableEq K] [Finite F] [IsSepClosed K]
    (W : WeierstrassCurve.Affine F) [W.IsElliptic]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    (coordinates : AddSubgroup.torsionBy
      ((W⁄K).toAffine.Point) (ell : ℤ) ≃ₗ[ZMod ell]
        (Fin 2 → ZMod ell)) :
    Matrix (Fin 2) (Fin 2) (ZMod ell) :=
  LinearMap.toMatrix'
    (coordinates.toLinearMap.comp
      (((TauCeti.Isogeny.Hom.ofIsogeny
        (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell).comp
          coordinates.symm.toLinearMap))

theorem actualMatrix_represents
    {F K : Type*} [Field F] [Field K] [Algebra F K]
    [DecidableEq K] [Finite F] [IsSepClosed K]
    (W : WeierstrassCurve.Affine F) [W.IsElliptic]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    (coordinates : AddSubgroup.torsionBy
      ((W⁄K).toAffine.Point) (ell : ℤ) ≃ₗ[ZMod ell]
        (Fin 2 → ZMod ell))
    (point) :
    coordinates
      ((TauCeti.Isogeny.Hom.ofIsogeny
        (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell
          point) = actualMatrix W ell coordinates *ᵥ coordinates point := by
  simp [actualMatrix]

theorem matrix_eq_entries (ell : Nat)
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell)) :
    SEAAtkinCompanion.matrix (M 0 0) (M 0 1) (M 1 0) (M 1 1) = M := by
  ext i j
  fin_cases i <;> fin_cases j <;> rfl

noncomputable def matrixProjectiveStep (ell : Nat) [Fact (Nat.Prime ell)]
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (s : Option (ZMod ell)) : Option (ZMod ell) :=
  SEAAtkinProjectiveCoordinate.powerImage
    (M 0 0) (M 0 1) (M 1 0) (M 1 1) 1 s

theorem actualMatrix_trace_det
    {F K : Type*} [Field F] [Field K] [Algebra F K]
    [DecidableEq K] [Finite F] [IsSepClosed K]
    (W : WeierstrassCurve.Affine F) [W.IsElliptic]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    (hEll : (ell : K) ≠ 0)
    (coordinates : AddSubgroup.torsionBy
      ((W⁄K).toAffine.Point) (ell : ℤ) ≃ₗ[ZMod ell]
        (Fin 2 → ZMod ell)) :
    (actualMatrix W ell coordinates).trace =
        (W.frobeniusTrace : ZMod ell) ∧
    (actualMatrix W ell coordinates).det =
        (Nat.card F : ZMod ell) := by
  exact ⟨SEAPrimeActualTrace.actual_frobenius_matrix_trace_eq_cardinality_trace
      W ell hEll coordinates _ (actualMatrix_represents W ell coordinates),
    SEAPrimeActualDeterminant.actual_frobenius_matrix_det_eq_field_card
      W ell hEll coordinates _ (actualMatrix_represents W ell coordinates)⟩

end Cryptopals.SEAPrimeFrobeniusBasisMatrix
