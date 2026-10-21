import SEAThreeEtaFrobeniusCoordinate
import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.Point.MapAlong

set_option autoImplicit false

/-! Point transport on a short source curve under a field automorphism
fixing its coefficients. The finite-field Frobenius is a specialization. -/
namespace Cryptopals.SEAThreeFrobeniusPoint

open Cryptopals.SEAThreeGenericAutomorphism
open Cryptopals.SEAThreeOrderThreeLines
open Cryptopals.SEAThreeEtaLineBijection
open Cryptopals.SEAThreeEtaLineClassification
open Cryptopals.SEAThreeEtaFrobeniusCoordinate
open WeierstrassCurve.Affine

private theorem ringEquiv_injective
    {F : Type*} [Field F] (σ : F ≃+* F) :
    Function.Injective σ.toRingHom := σ.injective

private theorem cast_point_zero
    {F : Type*} [Field F] [DecidableEq F]
    {W V : WeierstrassCurve F} (h : W = V) :
    (h ▸ (0 : W.toAffine.Point)) = (0 : V.toAffine.Point) := by
  cases h
  rfl

private theorem cast_point_add
    {F : Type*} [Field F] [DecidableEq F]
    {W V : WeierstrassCurve F} (h : W = V)
    (P Q : W.toAffine.Point) :
    (h ▸ (P + Q)) = (h ▸ P) + (h ▸ Q) := by
  cases h
  rfl

private theorem cast_point_xRep
    {F : Type*} [Field F] [DecidableEq F]
    {W V : WeierstrassCurve F} (h : W = V)
    (P : W.toAffine.Point) :
    (h ▸ P).xRep 0 = P.xRep 0 := by
  cases h
  rfl

private theorem cast_point_injective
    {F : Type*} [Field F] [DecidableEq F]
    {W V : WeierstrassCurve F} (h : W = V) :
    Function.Injective (fun P : W.toAffine.Point => h ▸ P) := by
  cases h
  intro P Q equal
  exact equal

private theorem cast_point_surjective
    {F : Type*} [Field F] [DecidableEq F]
    {W V : WeierstrassCurve F} (h : W = V) :
    Function.Surjective (fun P : W.toAffine.Point => h ▸ P) := by
  cases h
  intro P
  exact ⟨P, rfl⟩

theorem shortModel_map_eq
    {F : Type*} [Field F] (A B : F) (σ : F ≃+* F)
    (fixA : σ A = A) (fixB : σ B = B) :
    (shortModel A B).map σ.toRingHom = shortModel A B := by
  ext <;> simp [shortModel, WeierstrassCurve.map, fixA, fixB]

noncomputable def pointMap
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) (σ : F ≃+* F)
    (fixA : σ A = A) (fixB : σ B = B)
    (P : (shortModel A B).toAffine.Point) :
    (shortModel A B).toAffine.Point :=
  (shortModel_map_eq A B σ fixA fixB) ▸
    P.mapAlong σ.toRingHom (ringEquiv_injective σ)

theorem pointMap_zero
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) (σ : F ≃+* F)
    (fixA : σ A = A) (fixB : σ B = B) :
    pointMap A B σ fixA fixB (0 : (shortModel A B).toAffine.Point) = 0 := by
  unfold pointMap
  rw [Point.mapAlong_zero]
  exact cast_point_zero (shortModel_map_eq A B σ fixA fixB)

theorem pointMap_add
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) (σ : F ≃+* F)
    (fixA : σ A = A) (fixB : σ B = B)
    (P Q : (shortModel A B).toAffine.Point) :
    pointMap A B σ fixA fixB (P + Q) =
      pointMap A B σ fixA fixB P + pointMap A B σ fixA fixB Q := by
  unfold pointMap
  rw [Point.mapAlong_add]
  exact cast_point_add (shortModel_map_eq A B σ fixA fixB) _ _

theorem pointMap_xRep
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) (σ : F ≃+* F)
    (fixA : σ A = A) (fixB : σ B = B)
    (P : (shortModel A B).toAffine.Point) :
    (pointMap A B σ fixA fixB P).xRep 0 = σ (P.xRep 0) := by
  cases P with
  | zero =>
    change (pointMap A B σ fixA fixB (0 : (shortModel A B).toAffine.Point)).xRep 0 = _
    rw [pointMap_zero]
    change (1 : F) = σ 1
    simp
  | some x y h =>
    unfold pointMap
    rw [cast_point_xRep (shortModel_map_eq A B σ fixA fixB)]
    rfl

theorem pointMap_injective
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) (σ : F ≃+* F)
    (fixA : σ A = A) (fixB : σ B = B) :
    Function.Injective (pointMap A B σ fixA fixB) := by
  intro P Q equal
  have mapped : P.mapAlong σ.toRingHom (ringEquiv_injective σ) =
      Q.mapAlong σ.toRingHom (ringEquiv_injective σ) :=
    (cast_point_injective (shortModel_map_eq A B σ fixA fixB)) equal
  exact Point.mapAlong_injective σ.toRingHom (ringEquiv_injective σ) mapped

theorem pointMap_surjective
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) (σ : F ≃+* F)
    (fixA : σ A = A) (fixB : σ B = B) :
    Function.Surjective (pointMap A B σ fixA fixB) := by
  intro Q
  obtain ⟨R, rfl⟩ :=
    cast_point_surjective (shortModel_map_eq A B σ fixA fixB) Q
  obtain ⟨P, rfl⟩ := Point.mapAlong_surjective
    σ.toRingHom (ringEquiv_injective σ) σ.surjective R
  exact ⟨P, rfl⟩

noncomputable def pointAddEquiv
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) (σ : F ≃+* F)
    (fixA : σ A = A) (fixB : σ B = B) :
    (shortModel A B).toAffine.Point ≃+
      (shortModel A B).toAffine.Point :=
  { Equiv.ofBijective (pointMap A B σ fixA fixB)
      ⟨pointMap_injective A B σ fixA fixB,
        pointMap_surjective A B σ fixA fixB⟩ with
    map_add' := pointMap_add A B σ fixA fixB }

noncomputable def lineEquiv
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) (σ : F ≃+* F)
    (fixA : σ A = A) (fixB : σ B = B) :
    OrderThreeLines (shortModel A B).toAffine.Point ≃
      OrderThreeLines (shortModel A B).toAffine.Point :=
  orderThreeLineEquiv (pointAddEquiv A B σ fixA fixB)

theorem pointMap_mem_lineEquiv
    {F : Type*} [Field F] [DecidableEq F]
    (A B : F) (σ : F ≃+* F)
    (fixA : σ A = A) (fixB : σ B = B)
    (L : OrderThreeLines (shortModel A B).toAffine.Point)
    (P : (shortModel A B).toAffine.Point) (member : P ∈ L.1) :
    pointMap A B σ fixA fixB P ∈
      (lineEquiv A B σ fixA fixB L).1 := by
  change pointMap A B σ fixA fixB P ∈
    AddSubgroup.map (pointAddEquiv A B σ fixA fixB).toAddMonoidHom L.1
  exact ⟨P, member, rfl⟩

theorem eta_line_field_automorphism
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (σ : F ≃+* F) (fixA : σ A = A) (fixB : σ B = B)
    (L : OrderThreeLines (shortModel A B).toAffine.Point) :
    (etaOfLine A B two three notZero not1728
      (lineEquiv A B σ fixA fixB L)).1 =
        σ (etaOfLine A B two three notZero not1728 L).1 := by
  obtain ⟨P, order, line⟩ := represents_has_order_three_generator
    A B (etaOfLine A B two three notZero not1728 L).1 L.1
    (etaOfLine_represents A B two three notZero not1728 L)
  have member : P ∈ L.1 := by
    rw [line]
    exact ⟨1, by simp⟩
  have nonzero : P ≠ 0 := by
    intro zero
    simp [zero] at order
  have mappedNonzero : pointMap A B σ fixA fixB P ≠ 0 := by
    intro zero
    apply nonzero
    apply pointMap_injective A B σ fixA fixB
    simpa [pointMap_zero] using zero
  exact eta_coordinate_naturality A B two three notZero not1728
    σ fixA L (lineEquiv A B σ fixA fixB L)
    P (pointMap A B σ fixA fixB P) member
    (pointMap_mem_lineEquiv A B σ fixA fixB L P member)
    nonzero mappedNonzero (pointMap_xRep A B σ fixA fixB P)

end Cryptopals.SEAThreeFrobeniusPoint
