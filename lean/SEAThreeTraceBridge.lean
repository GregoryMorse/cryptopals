import SEAThreeAtkinCandidate
import SchoofGeneralFrobenius

set_option autoImplicit false

/-! Connect the actual level-three eta Frobenius matrix to the
finite-field curve's cardinality trace. -/
namespace Cryptopals.SEAThreeTraceBridge

open SEAThreeGenericAutomorphism SEAThreeFiniteFrobenius
open SEAThreeFrobeniusPoint SEAThreeProjectiveMatrixAction
open WeierstrassCurve.Affine

theorem shortModel_baseChange
    {K F : Type*} [Field K] [Field F] [Algebra K F]
    (a b : K) :
    (shortModel a b).toAffine.baseChange F =
      (shortModel (algebraMap K F a) (algebraMap K F b)).toAffine := by
  ext <;> simp [shortModel, WeierstrassCurve.Affine.baseChange,
    WeierstrassCurve.toAffine]

noncomputable def castPoint
    {F : Type*} [Field F] [DecidableEq F]
    {W V : WeierstrassCurve.Affine F} (same : W = V) :
    W.Point ≃+ V.Point := by
  cases same
  exact AddEquiv.refl _

private theorem castPoint_zero
    {F : Type*} [Field F] [DecidableEq F]
    {W V : WeierstrassCurve.Affine F} (same : W = V) :
    castPoint same (0 : W.Point) = (0 : V.Point) := by
  cases same
  rfl

private theorem castPoint_symm_zero
    {F : Type*} [Field F] [DecidableEq F]
    {W V : WeierstrassCurve.Affine F} (same : W = V) :
    (castPoint same).symm (0 : V.Point) = (0 : W.Point) := by
  cases same
  rfl

private theorem castPoint_point_zero
    {F : Type*} [Field F] [DecidableEq F]
    {W V : WeierstrassCurve.Affine F} (same : W = V) :
    castPoint same Point.zero = (Point.zero : V.Point) := by
  cases same
  rfl

private theorem castPoint_symm_point_zero
    {F : Type*} [Field F] [DecidableEq F]
    {W V : WeierstrassCurve.Affine F} (same : W = V) :
    (castPoint same).symm Point.zero = (Point.zero : W.Point) := by
  cases same
  rfl

private theorem castPoint_some
    {F : Type*} [Field F] [DecidableEq F]
    {W V : WeierstrassCurve.Affine F} (same : W = V)
    (x y : F) (h : W.Nonsingular x y) :
    ∃ h' : V.Nonsingular x y,
      castPoint same (Point.some x y h) = Point.some x y h' := by
  cases same
  exact ⟨h, rfl⟩

private theorem castPoint_symm_some
    {F : Type*} [Field F] [DecidableEq F]
    {W V : WeierstrassCurve.Affine F} (same : W = V)
    (x y : F) (h : V.Nonsingular x y) :
    ∃ h' : W.Nonsingular x y,
      (castPoint same).symm (Point.some x y h) = Point.some x y h' := by
  cases same
  exact ⟨h, rfl⟩

private theorem castWeierstrassPoint_some
    {F : Type*} [Field F] [DecidableEq F]
    {W V : WeierstrassCurve F} (same : W = V)
    (x y : F) (h : W.toAffine.Nonsingular x y) :
    ∃ h' : V.toAffine.Nonsingular x y,
      (same ▸ (Point.some x y h : W.toAffine.Point)) =
        Point.some x y h' := by
  cases same
  exact ⟨h, rfl⟩

private theorem pointMap_some
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) (σ : F ≃+* F)
    (fixA : σ A = A) (fixB : σ B = B)
    (x y : F) (h : (shortModel A B).toAffine.Nonsingular x y) :
    ∃ h' : (shortModel A B).toAffine.Nonsingular (σ x) (σ y),
      SEAThreeFrobeniusPoint.pointMap A B σ fixA fixB (Point.some x y h) =
        Point.some (σ x) (σ y) h' := by
  unfold SEAThreeFrobeniusPoint.pointMap
  rw [Point.mapAlong_some]
  exact castWeierstrassPoint_some
    (shortModel_map_eq A B σ fixA fixB) _ _ _

private theorem qFrobenius_eq_algHom
    (K : Type*) [Field K] [Fintype K]
    (x : Ω K) :
    qFrobenius K x = FiniteField.frobeniusAlgHom K (Ω K) x := by
  simp [qFrobenius]

/-- The eta-side point action is the same coordinate-power Frobenius
as the point-count characteristic theorem, after the curve cast. -/
theorem qPointMap_eq_frobenius
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    (P : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).toAffine.Point) :
    let same := shortModel_baseChange (F := Ω K) a b
    castPoint same
      (Point.map (FiniteField.frobeniusAlgHom K (Ω K))
        ((castPoint same).symm P)) =
      SEAThreeFrobeniusPoint.pointMap
        (algebraMap K (Ω K) a) (algebraMap K (Ω K) b)
        (qFrobenius K) (qFrobenius_fix K a)
        (qFrobenius_fix K b) P := by
  let same := shortModel_baseChange (F := Ω K) a b
  change castPoint same
      (Point.map (FiniteField.frobeniusAlgHom K (Ω K))
        ((castPoint same).symm P)) =
    SEAThreeFrobeniusPoint.pointMap
      (algebraMap K (Ω K) a) (algebraMap K (Ω K) b)
      (qFrobenius K) (qFrobenius_fix K a)
      (qFrobenius_fix K b) P
  cases P with
  | zero =>
      have mappedZero : Point.map
          (FiniteField.frobeniusAlgHom K (Ω K))
            (Point.zero :
              ((shortModel a b).toAffine.baseChange (Ω K)).Point) =
          Point.zero := rfl
      rw [castPoint_symm_point_zero, mappedZero,
        castPoint_point_zero]
      exact (SEAThreeFrobeniusPoint.pointMap_zero _ _ _ _ _).symm
  | some x y h =>
      obtain ⟨h', castBack⟩ := castPoint_symm_some same x y h
      rw [castBack, Point.map_some]
      obtain ⟨h'', castForward⟩ := castPoint_some same
        (FiniteField.frobeniusAlgHom K (Ω K) x)
        (FiniteField.frobeniusAlgHom K (Ω K) y) _
      rw [castForward]
      obtain ⟨h''', mapped⟩ := pointMap_some
        (algebraMap K (Ω K) a) (algebraMap K (Ω K) b)
        (qFrobenius K) (qFrobenius_fix K a)
        (qFrobenius_fix K b) x y h
      rw [mapped]
      congr 1

end Cryptopals.SEAThreeTraceBridge

