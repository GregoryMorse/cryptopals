import SEAPrimeFrobeniusBasisMatrix

set_option autoImplicit false

/-! A noncanonical basis of actual geometric prime torsion exists whenever
the auxiliary prime is invertible in the geometric field. This removes an
existence premise from the arbitrary-prime Frobenius matrix construction. -/
namespace Cryptopals.SEAPrimeChosenTorsionBasis

open WeierstrassCurve WeierstrassCurve.Affine

noncomputable def chosenBasis
    {F K : Type*} [Field F] [Field K] [Algebra F K]
    [DecidableEq K] [Finite F] [IsSepClosed K]
    (W : WeierstrassCurve.Affine F) [W.IsElliptic]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    (hEll : (ell : K) ≠ 0) :
    Module.Basis (Fin 2) (ZMod ell)
      (AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℤ)) :=
  Classical.choice ((W⁄K).nonempty_basis_torsionBy ell hEll)

noncomputable def chosenCoordinates
    {F K : Type*} [Field F] [Field K] [Algebra F K]
    [DecidableEq K] [Finite F] [IsSepClosed K]
    (W : WeierstrassCurve.Affine F) [W.IsElliptic]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    (hEll : (ell : K) ≠ 0) :
    AddSubgroup.torsionBy ((W⁄K).toAffine.Point) (ell : ℤ) ≃ₗ[ZMod ell]
      (Fin 2 → ZMod ell) :=
  (chosenBasis W ell hEll).repr.trans
    (Finsupp.linearEquivFunOnFinite (ZMod ell) (ZMod ell) (Fin 2))

end Cryptopals.SEAPrimeChosenTorsionBasis
