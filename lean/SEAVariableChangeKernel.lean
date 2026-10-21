import TauCeti.AlgebraicGeometry.EllipticCurve.Affine.FunctionField.Translation.VariableChange
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.Kernel
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.FunctionField

set_option autoImplicit false

/-! Kernels of composites with change-of-variables isogenies are carried
by the corresponding point-group equivalence. This is the bridge from the
short-model level-three kernel to the Tate and arbitrary-source kernels. -/
namespace Cryptopals.SEAVariableChangeKernel

open WeierstrassCurve.Affine
open TauCeti

theorem mem_kernel_comp_change_iff
    {F : Type*} [Field F] [DecidableEq F]
    {W₁ W₂ W₃ : WeierstrassCurve.Affine F}
    [W₁.IsElliptic] [W₂.IsElliptic]
    (C : WeierstrassCurve.VariableChange F)
    (change : C • W₁ = W₂)
    (ψ : Isogeny W₂ W₃)
    (P : (W₁⁄F).toAffine.Point)
    (Q : (W₂⁄F).toAffine.Point)
    (conjugation :
      (translation W₁ P : W₁.FunctionField →ₐ[F] W₁.FunctionField).comp
          (Isogeny.variableChangeIsogeny C change).fieldPullback =
        (Isogeny.variableChangeIsogeny C change).fieldPullback.comp
          (translation W₂ Q : W₂.FunctionField →ₐ[F] W₂.FunctionField)) :
    P ∈ (ψ.comp (Isogeny.variableChangeIsogeny C change)).ker ↔
      Q ∈ ψ.ker := by
  let iso := Isogeny.variableChangeIsogeny C change
  rw [Isogeny.mem_ker_iff, Isogeny.mem_ker_iff]
  constructor
  · intro fixed z hz
    obtain ⟨x, rfl⟩ := hz
    have left : translation W₁ P (iso.fieldPullback (ψ.fieldPullback x)) =
        iso.fieldPullback (ψ.fieldPullback x) := by
      apply fixed
      exact ⟨x, by rw [Isogeny.comp_fieldPullback]; rfl⟩
    have right := DFunLike.congr_fun conjugation (ψ.fieldPullback x)
    simp only [AlgHom.comp_apply] at right
    exact iso.fieldPullback.injective (right.symm.trans left)
  · intro fixed z hz
    obtain ⟨x, rfl⟩ := hz
    rw [Isogeny.comp_fieldPullback]
    have right : translation W₂ Q (ψ.fieldPullback x) = ψ.fieldPullback x :=
      fixed _ ⟨x, rfl⟩
    have left := DFunLike.congr_fun conjugation (ψ.fieldPullback x)
    simp only [AlgHom.comp_apply] at left
    calc
      translation W₁ P (iso.fieldPullback (ψ.fieldPullback x)) =
          iso.fieldPullback (translation W₂ Q (ψ.fieldPullback x)) := left
      _ = iso.fieldPullback (ψ.fieldPullback x) := congrArg iso.fieldPullback right

theorem mem_kernel_comp_change_iff_equiv
    {F : Type*} [Field F] [DecidableEq F]
    (W : WeierstrassCurve.Affine F) [W.IsElliptic]
    (C : WeierstrassCurve.VariableChange F)
    (D : WeierstrassCurve.Affine F)
    (ψ : Isogeny (C • W) D)
    (P : (W⁄F).toAffine.Point) :
    P ∈ (ψ.comp (Isogeny.variableChangeIsogeny C rfl)).ker ↔
      (W.pointEquivVariableChange F C).symm P ∈ ψ.ker := by
  exact mem_kernel_comp_change_iff C rfl ψ P _
    (translation_comp_fieldPullback_variableChangeIsogeny C P)

theorem kernel_comp_change_eq_comap
    {F : Type*} [Field F] [DecidableEq F]
    (W : WeierstrassCurve.Affine F) [W.IsElliptic]
    (C : WeierstrassCurve.VariableChange F)
    (D : WeierstrassCurve.Affine F)
    (ψ : Isogeny (C • W) D) :
    (ψ.comp (Isogeny.variableChangeIsogeny C rfl)).ker =
      ψ.ker.comap ((W.pointEquivVariableChange F C).symm.toAddMonoidHom) := by
  ext P
  exact mem_kernel_comp_change_iff_equiv W C D ψ P

theorem mem_kernel_cast_source_iff
    {F : Type*} [Field F] [DecidableEq F]
    {A B D : WeierstrassCurve.Affine F}
    [A.IsElliptic] [B.IsElliptic]
    (equal : A = B) (ψ : Isogeny B D)
    (P : (A⁄F).toAffine.Point) :
    P ∈ ((equal.symm ▸ ψ) : Isogeny A D).ker ↔
      (congrArg (fun W : WeierstrassCurve.Affine F =>
        (W⁄F).toAffine.Point) equal) ▸ P ∈ ψ.ker := by
  cases equal
  rfl

/-- The point-membership form of source-coordinate kernel transport when
the changed source is identified with a separately named model. -/
theorem mem_kernel_comp_change_cast_iff
    {F : Type*} [Field F] [DecidableEq F]
    {A B D : WeierstrassCurve.Affine F}
    [A.IsElliptic] [B.IsElliptic]
    (C : WeierstrassCurve.VariableChange F)
    (equal : C • A = B) (psi : Isogeny B D)
    (P : (A⁄F).toAffine.Point) :
    P ∈ (psi.comp (Isogeny.variableChangeIsogeny C equal)).ker ↔
      (congrArg (fun W : WeierstrassCurve.Affine F =>
        (W⁄F).toAffine.Point) equal) ▸
        ((A.pointEquivVariableChange F C).symm P) ∈ psi.ker := by
  cases equal
  exact mem_kernel_comp_change_iff_equiv A C D psi P

end Cryptopals.SEAVariableChangeKernel
