import SEAPrimeActualDeterminant
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Frobenius.Charpoly

set_option autoImplicit false

/-! The actual q-Frobenius matrix has the curve's cardinality trace at
every auxiliary prime coprime to the characteristic.  The one-minus-
Frobenius determinant is the rational point count. -/
namespace Cryptopals.SEAPrimeActualTrace

open WeierstrassCurve WeierstrassCurve.Affine
open scoped Matrix

theorem actual_frobenius_matrix_trace_eq_cardinality_trace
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
    M.trace = (W.frobeniusTrace : ZMod ell) := by
  let f := (TauCeti.Isogeny.Hom.ofIsogeny
    (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell
  have determinant :=
    SEAPrimeActualDeterminant.actual_frobenius_matrix_det_eq_field_card
      W ell hEll coordinates M represents
  have oneSubRep (point) :
      coordinates ((1 - f) point) =
        (1 - M) *ᵥ coordinates point := by
    simp [f, map_sub, Matrix.sub_mulVec, represents]
  have detOneSub : (1 - M).det = (W.pointCount : ZMod ell) := by
    have bridge := SEAPrimeActualDeterminant.determinant_eq_linearMap_det_of_represents
      ell coordinates (1 - f) (1 - M) oneSubRep
    rw [bridge]
    have mapEq : (1 - f) =
        (TauCeti.Isogeny.Hom.id (W⁄K).toAffine -
          TauCeti.Isogeny.Hom.ofIsogeny
            (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell := by
      simp [f, Module.End.one_eq_id,
        TauCeti.Isogeny.Hom.torsionLinearMap_sub,
        TauCeti.Isogeny.Hom.torsionLinearMap_id]
    rw [mapEq, TauCeti.Isogeny.Hom.det_torsionLinearMap hEll,
      TauCeti.Isogeny.Hom.degree_id_sub_ofIsogeny_baseChangeFrobenius_eq_pointCount]
  have identity := TauCeti.Matrix.det_smul_sub_smul_one_fin_two M (-1) (-1)
  rw [neg_one_smul, neg_one_smul, neg_sub_neg,
    detOneSub, determinant] at identity
  rw [WeierstrassCurve.frobeniusTrace_def]
  push_cast
  linear_combination identity

/-- The four entries used by the Atkin candidate scanner are the actual
Frobenius trace and field-size determinant in every auxiliary prime. -/
theorem actual_atkin_entries_trace_and_determinant
    {F K : Type*} [Field F] [Field K] [Algebra F K]
    [DecidableEq K] [Finite F] [IsSepClosed K]
    (W : WeierstrassCurve.Affine F) [W.IsElliptic]
    (ell : Nat) [Fact (Nat.Prime ell)] [NeZero ell]
    (hEll : (ell : K) ≠ 0)
    (coordinates : AddSubgroup.torsionBy
      ((W⁄K).toAffine.Point) (ell : ℤ) ≃ₗ[ZMod ell]
        (Fin 2 → ZMod ell))
    (a b c d : ZMod ell)
    (represents : ∀ point,
      coordinates
        ((TauCeti.Isogeny.Hom.ofIsogeny
          (TauCeti.Isogeny.baseChangeFrobenius K W)).torsionLinearMap ell
            point) =
              SEAAtkinCompanion.matrix a b c d *ᵥ coordinates point) :
    a + d = (W.frobeniusTrace : ZMod ell) ∧
      a * d - b * c = (Nat.card F : ZMod ell) := by
  have trace := actual_frobenius_matrix_trace_eq_cardinality_trace
    W ell hEll coordinates (SEAAtkinCompanion.matrix a b c d) represents
  have determinant :=
    SEAPrimeActualDeterminant.actual_frobenius_matrix_det_eq_field_card
      W ell hEll coordinates (SEAAtkinCompanion.matrix a b c d) represents
  constructor
  · simpa [SEAAtkinCompanion.matrix, Matrix.trace,
      Fin.sum_univ_two] using trace
  · simpa [SEAAtkinCompanion.matrix, Matrix.det_fin_two] using determinant

end Cryptopals.SEAPrimeActualTrace
