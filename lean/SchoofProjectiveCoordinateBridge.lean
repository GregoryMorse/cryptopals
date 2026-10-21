import SchoofPsi3ProjectiveRoot
import SEAThreeParity

/-! Transport of a linear endomorphism's projective action through a
    chosen rank-two coordinate isomorphism. -/
namespace Cryptopals.SchoofProjectiveCoordinateBridge

open scoped Matrix

local instance {G : Type*} [AddCommGroup G] :
    Module (ZMod 3) (AddSubgroup.torsionBy G 3) :=
  AddSubgroup.torsionBy.zmodModule

noncomputable def projectivizationEquiv
    {V W : Type*} [AddCommGroup V] [AddCommGroup W]
    [Module (ZMod 3) V] [Module (ZMod 3) W]
    (coordinates : V ≃ₗ[ZMod 3] W) :
    Projectivization (ZMod 3) V ≃
      Projectivization (ZMod 3) W where
  toFun := Projectivization.map coordinates.toLinearMap coordinates.injective
  invFun := Projectivization.map coordinates.symm.toLinearMap
    coordinates.symm.injective
  left_inv := by
    intro line
    induction line using Projectivization.ind with
    | h vector nonzero =>
      simp [Projectivization.map_mk]
  right_inv := by
    intro line
    induction line using Projectivization.ind with
    | h vector nonzero =>
      simp [Projectivization.map_mk]

theorem projectivizationEquiv_map
    {V : Type*} [AddCommGroup V] [Module (ZMod 3) V]
    (coordinates : V ≃ₗ[ZMod 3] (Fin 2 → ZMod 3))
    (f : V →ₗ[ZMod 3] V) (injective : Function.Injective f)
    (matrix : Matrix (Fin 2) (Fin 2) (ZMod 3))
    (matrixInjective : Function.Injective matrix.mulVecLin)
    (represents : ∀ point : V,
      coordinates (f point) = matrix *ᵥ coordinates point)
    (line : Projectivization (ZMod 3) V) :
    projectivizationEquiv coordinates
        (Projectivization.map f injective line) =
      Projectivization.map matrix.mulVecLin matrixInjective
        (projectivizationEquiv coordinates line) := by
  induction line using Projectivization.ind with
  | h point nonzero =>
    simp only [projectivizationEquiv, Equiv.coe_fn_mk,
      Projectivization.map_mk]
    congr 1
    exact represents point

theorem permutation_sign_of_equivariant
    {A B : Type*} [Fintype A] [Fintype B]
    [DecidableEq A] [DecidableEq B]
    (coordinates : A ≃ B)
    (source : Equiv.Perm A) (target : Equiv.Perm B)
    (equivariant : ∀ value, coordinates (source value) =
      target (coordinates value)) :
    source.sign = target.sign := by
  have conjugate : source =
      (coordinates.trans target).trans coordinates.symm := by
    ext value
    apply coordinates.injective
    simpa using equivariant value
  rw [conjugate, Equiv.Perm.sign_trans_trans_symm]

theorem matrix_root_permutation_sign
    {P R : Type*} [Fintype R] [DecidableEq R]
    (rootEquiv : P ≃ R) (rootFrobenius : Equiv.Perm R)
    (projectiveFrobenius : P → P)
    (rootAction : ∀ line,
      rootEquiv (projectiveFrobenius line) =
        rootFrobenius (rootEquiv line))
    (coordinates : P ≃ Projectivization (ZMod 3) (Fin 2 → ZMod 3))
    (a b c d : ZMod 3) (nonzero : a * d - b * c ≠ 0)
    (matrixAction : ∀ line,
      coordinates (projectiveFrobenius line) =
        Projectivization.map
          (Cryptopals.SEAThreeParity.matrix a b c d).mulVecLin
          (Cryptopals.SEAThreeParity.matrix_mulVec_injective
            a b c d nonzero)
          (coordinates line)) :
    (Cryptopals.SEAThreeParity.imagePerm a b c d nonzero).sign =
      rootFrobenius.sign := by
  let matchRoots : Fin 4 ≃ R :=
    (Cryptopals.SEAThreeParity.lineEquiv.trans coordinates.symm).trans
      rootEquiv
  apply permutation_sign_of_equivariant matchRoots
    (Cryptopals.SEAThreeParity.imagePerm a b c d nonzero)
    rootFrobenius
  intro point
  have matrixLine :=
    Cryptopals.SEAThreeParity.lineEquiv_matrix_action
      a b c d nonzero point
  have transported :=
    matrixAction (coordinates.symm
      (Cryptopals.SEAThreeParity.lineEquiv point))
  simp only [Equiv.apply_symm_apply] at transported
  have projectiveLine :
      coordinates.symm
          (Cryptopals.SEAThreeParity.lineEquiv
            (Cryptopals.SEAThreeParity.imagePerm
              a b c d nonzero point)) =
        projectiveFrobenius
          (coordinates.symm
            (Cryptopals.SEAThreeParity.lineEquiv point)) := by
    apply coordinates.injective
    simpa using matrixLine.symm.trans transported.symm
  change rootEquiv
      (coordinates.symm
        (Cryptopals.SEAThreeParity.lineEquiv
          (Cryptopals.SEAThreeParity.imagePerm
            a b c d nonzero point))) =
      rootFrobenius
        (rootEquiv
          (coordinates.symm
            (Cryptopals.SEAThreeParity.lineEquiv point)))
  rw [projectiveLine, rootAction]

set_option linter.style.haveILetI false in
theorem actual_three_torsion_projective_matrix
    (p : ℕ) [Fact p.Prime] (a b : ℤ)
    (large : 3 < p)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3) ≃ₗ[ZMod 3]
          (Fin 2 → ZMod 3),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 3),
        matrix.det ≠ 0 ∧
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              (K := K) p a b 3 point) =
            matrix *ᵥ coordinates point) ∧
        ∀ line : Projectivization (ZMod 3)
            (AddSubgroup.torsionBy
              (Cryptopals.QuadraticTwistCount.shortCurve
                (a : K) (b : K)).Point 3),
          ∃ matrixInjective : Function.Injective matrix.mulVecLin,
            projectivizationEquiv coordinates
                (Cryptopals.SchoofPsi3ProjectiveRoot.projectiveFrobenius
                  (K := K) p a b line) =
              Projectivization.map matrix.mulVecLin matrixInjective
                (projectivizationEquiv coordinates line) := by
  obtain ⟨coordinates, matrix, represents, determinant⟩ :=
    Cryptopals.SchoofFrobeniusMatrix.curve_three_torsion_frobenius_matrix_det_nonzero
      p a b large nonsingular (K := K)
  refine ⟨coordinates, matrix, determinant, represents, ?_⟩
  intro line
  have matrixInjective : Function.Injective matrix.mulVecLin := by
    apply Matrix.mulVec_injective_iff_isUnit.mpr
    exact (Matrix.isUnit_iff_isUnit_det matrix).mpr
      (isUnit_iff_ne_zero.mpr determinant)
  refine ⟨matrixInjective, ?_⟩
  have fInjective : Function.Injective
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) p a b 3) := by
    intro left right equal
    apply Subtype.ext
    apply Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_injective
      (K := K) a b p
    exact congrArg Subtype.val equal
  letI : Module (ZMod 3)
      (AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point 3) :=
    AddSubgroup.torsionBy.zmodModule
  have abstract := projectivizationEquiv_map coordinates
    (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
      (K := K) p a b 3) fInjective matrix matrixInjective represents line
  exact abstract

end Cryptopals.SchoofProjectiveCoordinateBridge
