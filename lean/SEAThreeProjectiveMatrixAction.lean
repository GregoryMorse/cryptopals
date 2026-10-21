import SEAThreeEtaIndexedFrobenius
import SEAAtkinProjectiveCoordinate

set_option autoImplicit false

/-! The explicit 2-by-2 action on the four projective three-torsion
directions. This calculation will identify a chosen torsion-basis
Frobenius matrix with the indexed eta-root permutation. -/
namespace Cryptopals.SEAThreeProjectiveMatrixAction

open SEAPrimeProjectiveLines SEAPrimeCyclicSubgroups
open SEAAtkinProjectiveCoordinate
open SEAThreeOrderThreeLines
open SEAThreeEtaParameter SEAThreeGenericAutomorphism
open SEAThreeEtaIndexedNorm SEAThreeFrobeniusPoint
open SEAThreeFiniteFrobenius SEAThreeEtaIndexedFrobenius
open SEAThreeEtaAlgebraicNorm SEAThreeEtaGenericRoots
open Polynomial

private theorem coordinate_zero (x : ZMod 3) :
    coordinate x 0 = none := by simp [coordinate]

def matrixPairHom (a b c d : ZMod 3) :
    (ZMod 3 × ZMod 3) →+ (ZMod 3 × ZMod 3) where
  toFun v := (a * v.1 + b * v.2, c * v.1 + d * v.2)
  map_zero' := by ext <;> simp
  map_add' v w := by ext <;> simp [mul_add, add_assoc, add_left_comm]

theorem matrixPairHom_smul (a b c d t : ZMod 3)
    (v : ZMod 3 × ZMod 3) :
    matrixPairHom a b c d (t * v.1, t * v.2) =
      (t * (matrixPairHom a b c d v).1,
       t * (matrixPairHom a b c d v).2) := by
  ext <;> simp [matrixPairHom] <;> ring

theorem map_lineSubgroup (a b c d x y : ZMod 3) :
    AddSubgroup.map (matrixPairHom a b c d) (lineSubgroup x y) =
      lineSubgroup (a*x+b*y) (c*x+d*y) := by
  ext v
  constructor
  · rintro ⟨w, ⟨t, rfl⟩, rfl⟩
    refine ⟨t, ?_⟩
    exact matrixPairHom_smul a b c d t (x,y)
  · rintro ⟨t, rfl⟩
    refine ⟨(t*x,t*y), ⟨t, rfl⟩, ?_⟩
    exact matrixPairHom_smul a b c d t (x,y)

theorem powerImage_one_eq_coordinate (a b c d : ZMod 3)
    (s : Option (ZMod 3)) :
    powerImage a b c d 1 s =
      coordinate
        (a * (representative s).1 + b * (representative s).2)
        (c * (representative s).1 + d * (representative s).2) := by
  simp [powerImage, SEAAtkinCompanion.matrix, Matrix.mulVec]

/-- The Atkin `powerImage` at one step is precisely the image of the
canonical projective subgroup under the same 2-by-2 linear map. -/
theorem canonical_line_matrix_action (a b c d : ZMod 3)
    (determinantNonzero : a*d-b*c ≠ 0)
    (s : Option (ZMod 3)) :
    AddSubgroup.map (matrixPairHom a b c d)
      (coordinateLineEquiv (F := ZMod 3) s).1 =
        (coordinateLineEquiv (F := ZMod 3)
          (powerImage a b c d 1 s)).1 := by
  let x := a * (representative s).1 + b * (representative s).2
  let y := c * (representative s).1 + d * (representative s).2
  have nonzero : x ≠ 0 ∨ y ≠ 0 := by
    simpa [x, y, SEAAtkinCompanion.matrix,
      Matrix.mulVec, dotProduct, Fin.sum_univ_two] using
      (power_image_nonzero a b c d 1 s determinantNonzero)
  rw [powerImage_one_eq_coordinate]
  change AddSubgroup.map (matrixPairHom a b c d)
      (lineSubgroup (representative s).1 (representative s).2) =
        lineSubgroup (representative (coordinate x y)).1
          (representative (coordinate x y)).2
  rw [map_lineSubgroup]
  exact (lineSubgroup_eq_iff_sameLine x y _ _ nonzero).mpr
    (by obtain ⟨t, ht, hx, hy⟩ := normalize x y nonzero
        exact ⟨t, ht, hx, hy⟩)

/-- An additive automorphism of `(ZMod 3)²` is automatically linear;
its columns are the images of the two standard basis vectors. -/
theorem addEquiv_pair_matrix (e :
    (ZMod 3 × ZMod 3) ≃+ (ZMod 3 × ZMod 3))
    (v : ZMod 3 × ZMod 3) :
    e v = matrixPairHom
      (e (1,0)).1 (e (0,1)).1
      (e (1,0)).2 (e (0,1)).2 v := by
  have split : v = v.1 • (1,0) + v.2 • (0,1) := by
    ext <;> simp
  rw [split, e.map_add, ZMod.map_smul e, ZMod.map_smul e]
  ext <;> simp [matrixPairHom, Prod.smul_mk, smul_eq_mul] <;> ring

theorem det_nonzero_of_injective_pair :
    ∀ a b c d : ZMod 3,
      Function.Injective (matrixPairHom a b c d) →
        a*d-b*c ≠ 0 := by
  intro a b c d injective
  let M := SEAAtkinCompanion.matrix a b c d
  have injectiveVector : Function.Injective M.mulVec := by
    intro v w equal
    have pairEqual : matrixPairHom a b c d (v 0, v 1) =
        matrixPairHom a b c d (w 0, w 1) := by
      ext
      · have h := congrFun equal 0
        simpa [M, SEAAtkinCompanion.matrix, Matrix.mulVec,
          dotProduct, Fin.sum_univ_two, matrixPairHom] using h
      · have h := congrFun equal 1
        simpa [M, SEAAtkinCompanion.matrix, Matrix.mulVec,
          dotProduct, Fin.sum_univ_two, matrixPairHom] using h
    have same := injective pairEqual
    funext i
    fin_cases i
    · exact congrArg Prod.fst same
    · exact congrArg Prod.snd same
  have unit : IsUnit M := Matrix.mulVec_injective_iff_isUnit.mp injectiveVector
  have detUnit : IsUnit M.det := (Matrix.isUnit_iff_isUnit_det M).mp unit
  simpa [M, SEAAtkinCompanion.matrix, Matrix.det_fin_two] using detUnit.ne_zero

theorem addEquiv_pair_matrix_det_nonzero (e :
    (ZMod 3 × ZMod 3) ≃+ (ZMod 3 × ZMod 3)) :
    (e (1,0)).1 * (e (0,1)).2 -
      (e (0,1)).1 * (e (1,0)).2 ≠ 0 := by
  apply det_nonzero_of_injective_pair
  intro u v same
  apply e.injective
  simpa only [← addEquiv_pair_matrix e] using same

theorem addEquiv_coordinate_line_action (e :
    (ZMod 3 × ZMod 3) ≃+ (ZMod 3 × ZMod 3))
    (s : Option (ZMod 3)) :
    AddSubgroup.map (e : (ZMod 3 × ZMod 3) →+
      (ZMod 3 × ZMod 3))
      (coordinateLineEquiv (F := ZMod 3) s).1 =
        (coordinateLineEquiv (F := ZMod 3)
          (powerImage
            (e (1,0)).1 (e (0,1)).1
            (e (1,0)).2 (e (0,1)).2 1 s)).1 := by
  have sameHom : (e : (ZMod 3 × ZMod 3) →+
      (ZMod 3 × ZMod 3)) =
        matrixPairHom
          (e (1,0)).1 (e (0,1)).1
          (e (1,0)).2 (e (0,1)).2 := by
    apply AddMonoidHom.ext
    intro v
    exact addEquiv_pair_matrix e v
  rw [sameHom]
  exact canonical_line_matrix_action _ _ _ _
    (addEquiv_pair_matrix_det_nonzero e) s

theorem orderThreeLine_coordinate_action (e :
    (ZMod 3 × ZMod 3) ≃+ (ZMod 3 × ZMod 3))
    (s : Option (ZMod 3)) :
    orderThreeLineEquiv e
      (zmodLineEquiv.symm (coordinateLineEquiv (F := ZMod 3) s)) =
        zmodLineEquiv.symm
          (coordinateLineEquiv (F := ZMod 3)
            (powerImage
              (e (1,0)).1 (e (0,1)).1
              (e (1,0)).2 (e (0,1)).2 1 s)) := by
  apply zmodLineEquiv.injective
  apply Subtype.ext
  exact addEquiv_coordinate_line_action e s

/-- Restricting a cyclic line to three-torsion commutes with every
additive automorphism of the ambient point group. -/
theorem toTorsionLine_natural
    {G : Type*} [AddCommGroup G] (e : G ≃+ G)
    (L : OrderThreeLines G) :
    toTorsionLine (orderThreeLineEquiv e L) =
      orderThreeLineEquiv (e.torsionByCongr 3) (toTorsionLine L) := by
  apply Subtype.ext
  ext P
  change (P : G) ∈ AddSubgroup.map (e : G →+ G) L.1 ↔
    P ∈ AddSubgroup.map
      (e.torsionByCongr 3 :
        AddSubgroup.torsionBy G 3 →+
          AddSubgroup.torsionBy G 3)
      (L.1.addSubgroupOf (AddSubgroup.torsionBy G 3))
  constructor
  · rintro ⟨Q, inL, hPQ⟩
    have inTorsion : Q ∈ AddSubgroup.torsionBy G 3 :=
      order_three_line_le_torsion L.1 L.2 inL
    refine ⟨⟨Q, inTorsion⟩, ?_, ?_⟩
    · exact (AddSubgroup.mem_addSubgroupOf).mpr inL
    · apply Subtype.ext
      change e Q = (P : G)
      exact hPQ
  · rintro ⟨Q, inL, hPQ⟩
    refine ⟨Q.1, (AddSubgroup.mem_addSubgroupOf).mp inL, ?_⟩
    exact congrArg Subtype.val hPQ

theorem orderThreeLineEquiv_trans
    {G H I : Type*} [AddGroup G] [AddGroup H] [AddGroup I]
    (e : G ≃+ H) (f : H ≃+ I) (L : OrderThreeLines G) :
    orderThreeLineEquiv (e.trans f) L =
      orderThreeLineEquiv f (orderThreeLineEquiv e L) := by
  apply Subtype.ext
  ext v
  constructor
  · rintro ⟨u, hu, rfl⟩
    exact ⟨e u, ⟨u, hu, rfl⟩, rfl⟩
  · rintro ⟨w, ⟨u, hu, rfl⟩, rfl⟩
    exact ⟨u, hu, rfl⟩

theorem orderThreeLineEquiv_refl
    {G : Type*} [AddGroup G] (L : OrderThreeLines G) :
    orderThreeLineEquiv (AddEquiv.refl G) L = L := by
  apply Subtype.ext
  ext v
  simp [orderThreeLineEquiv]

theorem orderThreeLineEquiv_symm
    {G H : Type*} [AddGroup G] [AddGroup H]
    (e : G ≃+ H) :
    (orderThreeLineEquiv e).symm = orderThreeLineEquiv e.symm := by
  apply Equiv.ext
  intro L
  apply (orderThreeLineEquiv e).injective
  rw [Equiv.apply_symm_apply]
  rw [← orderThreeLineEquiv_trans, e.symm_trans_self,
    orderThreeLineEquiv_refl]

theorem orderThreeLineEquiv_conjugate
    {G H : Type*} [AddGroup G] [AddGroup H]
    (basis : G ≃+ H) (f : G ≃+ G)
    (L : OrderThreeLines H) :
    orderThreeLineEquiv f ((orderThreeLineEquiv basis).symm L) =
      (orderThreeLineEquiv basis).symm
        (orderThreeLineEquiv
          ((basis.symm.trans f).trans basis) L) := by
  rw [orderThreeLineEquiv_symm]
  have same : (((basis.symm.trans f).trans basis).trans basis.symm) =
      basis.symm.trans f := by
    apply AddEquiv.ext
    intro x
    simp
  calc
    orderThreeLineEquiv f (orderThreeLineEquiv basis.symm L) =
        orderThreeLineEquiv (basis.symm.trans f) L :=
      (orderThreeLineEquiv_trans basis.symm f L).symm
    _ = orderThreeLineEquiv
          (((basis.symm.trans f).trans basis).trans basis.symm) L := by
      rw [same]
    _ = orderThreeLineEquiv basis.symm
          (orderThreeLineEquiv ((basis.symm.trans f).trans basis) L) :=
      orderThreeLineEquiv_trans _ _ L

noncomputable def coordinateFrobenius
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (three : (3 : F) ≠ 0)
    (σ : F ≃+* F) (fixA : σ A = A) (fixB : σ B = B) :
    (ZMod 3 × ZMod 3) ≃+ (ZMod 3 × ZMod 3) :=
  ((chosenTorsionBasis A B three).symm.trans
    ((pointAddEquiv A B σ fixA fixB).torsionByCongr 3)).trans
      (chosenTorsionBasis A B three)

theorem optionLine_torsion
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (s : Option (ZMod 3)) :
    toTorsionLine (optionLineEquiv A B two three notZero not1728 s) =
      (orderThreeLineEquiv (chosenTorsionBasis A B three)).symm
        (zmodLineEquiv.symm
          (coordinateLineEquiv (F := ZMod 3) s)) := by
  change (curveLineTorsionEquiv A B two three notZero not1728)
      (optionLineEquiv A B two three notZero not1728 s) = _
  simp [optionLineEquiv]

/-- The actual field-automorphism action on a geometric eta line is
the Atkin matrix action in the *same* chosen three-torsion basis. -/
theorem actual_line_matrix_action
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (A B : F) [elliptic : (shortModel A B).IsElliptic]
    (two : (2 : F) ≠ 0) (three : (3 : F) ≠ 0)
    (notZero : (shortModel A B).j ≠ 0)
    (not1728 : (shortModel A B).j ≠ 1728)
    (σ : F ≃+* F) (fixA : σ A = A) (fixB : σ B = B)
    (s : Option (ZMod 3)) :
    let e := coordinateFrobenius A B three σ fixA fixB
    lineEquiv A B σ fixA fixB
        (optionLineEquiv A B two three notZero not1728 s) =
      optionLineEquiv A B two three notZero not1728
        (powerImage
          (e (1,0)).1 (e (0,1)).1
          (e (1,0)).2 (e (0,1)).2 1 s) := by
  let basis := chosenTorsionBasis A B three
  let f := pointAddEquiv A B σ fixA fixB
  let e := coordinateFrobenius A B three σ fixA fixB
  apply (curveLineTorsionEquiv A B two three notZero not1728).injective
  change toTorsionLine
      (orderThreeLineEquiv f
        (optionLineEquiv A B two three notZero not1728 s)) =
    toTorsionLine
      (optionLineEquiv A B two three notZero not1728
        (powerImage
          (e (1,0)).1 (e (0,1)).1
          (e (1,0)).2 (e (0,1)).2 1 s))
  rw [toTorsionLine_natural,
    optionLine_torsion A B two three notZero not1728 s,
    optionLine_torsion A B two three notZero not1728]
  rw [orderThreeLineEquiv_conjugate]
  have indexed := orderThreeLine_coordinate_action e s
  exact congrArg (orderThreeLineEquiv basis).symm indexed

noncomputable def qCoordinateFrobenius
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (three : (3 : Ω K) ≠ 0) :
    (ZMod 3 × ZMod 3) ≃+ (ZMod 3 × ZMod 3) :=
  coordinateFrobenius _ _ three (qFrobenius K)
    (qFrobenius_fix K a) (qFrobenius_fix K b)

/-- The indexed geometric Frobenius permutation is *exactly* Atkin's
one-step projective matrix action at level three. -/
theorem indexFrobenius_eq_powerImage
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (two : (2 : Ω K) ≠ 0) (three : (3 : Ω K) ≠ 0)
    (notZero : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 1728)
    (s : Option (ZMod 3)) :
    let e := qCoordinateFrobenius a b three
    indexFrobenius a b two three notZero not1728 s =
      powerImage
        (e (1,0)).1 (e (0,1)).1
        (e (1,0)).2 (e (0,1)).2 1 s := by
  let e := qCoordinateFrobenius a b three
  apply (optionLineEquiv _ _ two three notZero not1728).injective
  simpa only [indexFrobenius, Equiv.trans_apply,
    Equiv.apply_symm_apply, qCoordinateFrobenius] using
    (actual_line_matrix_action _ _ two three notZero not1728
      (qFrobenius K) (qFrobenius_fix K a) (qFrobenius_fix K b) s)

theorem etaIndex_matrix_frobenius
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (two : (2 : Ω K) ≠ 0) (three : (3 : Ω K) ≠ 0)
    (notZero : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 1728)
    (s : Option (ZMod 3)) :
    let e := qCoordinateFrobenius a b three
    etaIndex a b two three notZero not1728
      (powerImage
        (e (1,0)).1 (e (0,1)).1
        (e (1,0)).2 (e (0,1)).2 1 s) =
      (etaIndex a b two three notZero not1728 s) ^ Fintype.card K := by
  simpa only [indexFrobenius_eq_powerImage a b two three
    notZero not1728 s] using
    (etaIndex_frobenius a b two three notZero not1728 s)

/-- The complete generic level-three finite-field eta handoff: one
actual invertible Frobenius matrix, the exact four-line algebraic norm,
and the one-step law for the same indexed eta values. -/
theorem level_three_atkin_norm_and_step
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [baseElliptic : (shortModel a b).IsElliptic]
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (two : (2 : Ω K) ≠ 0) (three : (3 : Ω K) ≠ 0)
    (notZero : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 1728) :
    ∃ aa bb cc dd : ZMod 3,
      aa*dd-bb*cc ≠ 0 ∧
      (relationFiber (shortModel a b).j).map (algebraMap K (Ω K)) =
        ∏ s : Option (ZMod 3),
          (Polynomial.X - Polynomial.C
            (etaIndex a b two three notZero not1728 s)) ∧
      ∀ s : Option (ZMod 3),
        etaIndex a b two three notZero not1728
          (powerImage aa bb cc dd 1 s) =
            (etaIndex a b two three notZero not1728 s) ^ Fintype.card K := by
  let e := qCoordinateFrobenius a b three
  refine ⟨(e (1,0)).1, (e (0,1)).1,
    (e (1,0)).2, (e (0,1)).2,
    addEquiv_pair_matrix_det_nonzero e,
    etaIndex_norm a b two three notZero not1728, ?_⟩
  intro s
  exact etaIndex_matrix_frobenius a b two three notZero not1728 s

/-- The generic eta fiber is already squarefree over the finite base
field; no host-supplied derivative-gcd certificate is needed here. -/
theorem base_field_generic_fiber_separable
    {K : Type*} [Field K] [Fintype K] [DecidableEq (Ω K)]
    (a b : K)
    [baseElliptic : (shortModel a b).IsElliptic]
    [elliptic : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).IsElliptic]
    (three : (3 : Ω K) ≠ 0)
    (notZero : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 0)
    (not1728 : (shortModel (algebraMap K (Ω K) a)
      (algebraMap K (Ω K) b)).j ≠ 1728) :
    (relationFiber (shortModel a b).j).Separable := by
  have jbase : algebraMap K (Ω K) (shortModel a b).j =
      (shortModel (algebraMap K (Ω K) a)
        (algebraMap K (Ω K) b)).j := by
    simpa only [shortModel_map] using
      ((shortModel a b).map_j (algebraMap K (Ω K))).symm
  apply (Polynomial.separable_map (algebraMap K (Ω K))).mp
  rw [relationFiber_map, jbase]
  exact generic_fiber_separable _ three notZero not1728

/-- On a nonscalar level-three Frobenius action, the characteristic
equation at the first basis vector alone identifies the matrix trace.
The matrix's lower-left entry is nonzero because it moves that line. -/
theorem trace_of_nonfixed_first_line
    (e : (ZMod 3 × ZMod 3) ≃+ (ZMod 3 × ZMod 3))
    (p t : ZMod 3)
    (characteristic : ∀ v : ZMod 3 × ZMod 3,
      e (e v) + p • v = t • e v)
    (movesFirstLine :
      powerImage
        (e (1,0)).1 (e (0,1)).1
        (e (1,0)).2 (e (0,1)).2 1 none ≠ none) :
    (e (1,0)).1 + (e (0,1)).2 = t := by
  let a := (e (1,0)).1
  let c := (e (1,0)).2
  let d := (e (0,1)).2
  have cNonzero : c ≠ 0 := by
    intro zero
    apply movesFirstLine
    have atNone := powerImage_one_eq_coordinate
      (e (1,0)).1 (e (0,1)).1
      (e (1,0)).2 (e (0,1)).2 none
    simp only [representative, mul_one, mul_zero,
      add_zero] at atNone
    rw [atNone, show (e (1,0)).2 = 0 from zero]
    exact coordinate_zero _
  have atBasis := characteristic (1,0)
  have second := congrArg Prod.snd atBasis
  have equality : c*a + d*c = t*c := by
    rw [addEquiv_pair_matrix e (e (1,0))] at second
    change (c*a+d*c) + 0 = t*c at second
    simpa only [add_zero] using second
  apply (mul_right_cancel₀ cNonzero)
  calc
    (a+d)*c = c*a + d*c := by ring
    _ = t*c := equality

/-- The same nonfixed line also identifies the determinant with the
constant coefficient of the characteristic equation. -/
theorem determinant_of_nonfixed_first_line
    (e : (ZMod 3 × ZMod 3) ≃+ (ZMod 3 × ZMod 3))
    (p t : ZMod 3)
    (characteristic : ∀ v : ZMod 3 × ZMod 3,
      e (e v) + p • v = t • e v)
    (movesFirstLine :
      powerImage
        (e (1,0)).1 (e (0,1)).1
        (e (1,0)).2 (e (0,1)).2 1 none ≠ none) :
    (e (1,0)).1 * (e (0,1)).2 -
      (e (0,1)).1 * (e (1,0)).2 = p := by
  let a := (e (1,0)).1
  let b := (e (0,1)).1
  let c := (e (1,0)).2
  let d := (e (0,1)).2
  have trace : a + d = t :=
    trace_of_nonfixed_first_line e p t characteristic movesFirstLine
  have atBasis := congrArg Prod.fst (characteristic (1,0))
  rw [addEquiv_pair_matrix e (e (1,0))] at atBasis
  have first : (a*a+b*c) + p = t*a := by
    simpa [matrixPairHom, Prod.smul_mk, smul_eq_mul] using atBasis
  rw [← trace] at first
  linear_combination -first


end Cryptopals.SEAThreeProjectiveMatrixAction
