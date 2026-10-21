import SEAComplexMarkedKernelIndex
import SEAComplexIndexedIsogeny

import Mathlib.Tactic

set_option autoImplicit false

/-! The indexed analytic isogeny is transported from the source complex
torus to its actual Weierstrass elliptic curve. Its kernel is precisely
the marked cyclic subgroup classified by the eta coset. -/
namespace Cryptopals.SEAComplexMarkedIsogeny

open scoped MatrixGroups
open SEAComplexLatticeIsogeny
open SEAComplexAllQuotientPeriods
open SEAComplexAllDiscriminant
open SEAComplexWeierstrassCurve
open SEAComplexIndexedIsogeny
open SEAComplexMarkedKernel
open SEAComplexMarkedKernelIndex

noncomputable def indexedCurveHom (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve τ) →+
      WeierstrassCurve.Affine.Point (quotientCurve τ ell index) :=
  (indexedEllipticPointHom τ ell prime index).comp
    (sourceTorusCurveAddEquiv τ).symm.toAddMonoidHom

theorem indexedCurveHom_on_torus (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (q : ComplexTorus τ) :
    indexedCurveHom τ ell prime index (sourceTorusCurveAddEquiv τ q) =
      indexedEllipticPointHom τ ell prime index q := by
  simp [indexedCurveHom]

theorem indexedCurveHom_surjective (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    Function.Surjective (indexedCurveHom τ ell prime index) := by
  intro p
  obtain ⟨q, hq⟩ := indexedEllipticPointHom_surjective τ ell prime index p
  exact ⟨sourceTorusCurveAddEquiv τ q,
    (indexedCurveHom_on_torus τ ell prime index q).trans hq⟩

theorem indexedCurveHom_ker (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    (indexedCurveHom τ ell prime index).ker =
      (analyticSubgroup τ ell prime index).map
        (sourceTorusCurveAddEquiv τ).toAddMonoidHom := by
  ext p
  constructor
  · intro hp
    apply AddSubgroup.mem_map.mpr
    refine ⟨(sourceTorusCurveAddEquiv τ).symm p, ?_, by simp⟩
    rw [← indexedEllipticPointHom_ker]
    change (indexedEllipticPointHom τ ell prime index)
      ((sourceTorusCurveAddEquiv τ).symm p) = 0 at hp
    exact hp
  · intro hp
    obtain ⟨q, hq, rfl⟩ := AddSubgroup.mem_map.mp hp
    have hq' : q ∈ (indexedEllipticPointHom τ ell prime index).ker := by
      rwa [indexedEllipticPointHom_ker]
    change (indexedEllipticPointHom τ ell prime index) q = 0 at hq'
    change (indexedEllipticPointHom τ ell prime index)
      ((sourceTorusCurveAddEquiv τ).symm
        ((sourceTorusCurveAddEquiv τ) q)) = 0
    simpa using hq'

theorem indexedCurveHom_ker_eq_matrix (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (A : SL(2, ℤ)) :
    (indexedCurveHom τ ell prime (analyticIndexOfMatrix ell prime A)).ker =
      matrixEllipticKernel τ ell prime A := by
  rw [indexedCurveHom_ker, ← matrixTorusKernel_eq_analytic_index]
  rfl

theorem indexedCurveHom_kernel_card (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (A : SL(2, ℤ)) :
    Nat.card (indexedCurveHom τ ell prime
      (analyticIndexOfMatrix ell prime A)).ker = ell := by
  rw [indexedCurveHom_ker_eq_matrix]
  exact matrixEllipticKernel_card τ ell prime A

theorem indexedCurveHom_kernel_eq_iff_gamma0 (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (A B : SL(2, ℤ)) :
    (indexedCurveHom τ ell prime (analyticIndexOfMatrix ell prime A)).ker =
      (indexedCurveHom τ ell prime (analyticIndexOfMatrix ell prime B)).ker ↔
        A⁻¹ * B ∈ CongruenceSubgroup.Gamma0 ell := by
  rw [indexedCurveHom_ker_eq_matrix,
    indexedCurveHom_ker_eq_matrix,
    matrixEllipticKernel_eq_iff_gamma0]

noncomputable def markedCurveQuotientEquiv (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (A : SL(2, ℤ)) :
    (WeierstrassCurve.Affine.Point (SEAComplexJInvariant.sourceCurve τ) ⧸
      matrixEllipticKernel τ ell prime A) ≃+
      WeierstrassCurve.Affine.Point
        (quotientCurve τ ell (analyticIndexOfMatrix ell prime A)) :=
  (QuotientAddGroup.quotientAddEquivOfEq
      (indexedCurveHom_ker_eq_matrix τ ell prime A).symm).trans
    (QuotientAddGroup.quotientKerEquivOfSurjective
      (indexedCurveHom τ ell prime (analyticIndexOfMatrix ell prime A))
      (indexedCurveHom_surjective τ ell prime
        (analyticIndexOfMatrix ell prime A)))

theorem equal_indexed_isogeny_kernels_same_eta (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell))
    (A B : SL(2, ℤ))
    (same : (indexedCurveHom τ ell prime
        (analyticIndexOfMatrix ell prime A)).ker =
      (indexedCurveHom τ ell prime
        (analyticIndexOfMatrix ell prime B)).ker) :
    SEAEtaFricke.analyticEtaQuotient
      (((A⁻¹ * B) •
        SEAComplexEtaQuotientCoordinates.quotientAnalyticParameter τ ell index :
          UpperHalfPlane) : ℂ) ell (SEAEtaParameters.sourceS ell) =
    SEAEtaFricke.analyticEtaQuotient
      (SEAComplexEtaQuotientCoordinates.quotientAnalyticParameter τ ell index : ℂ)
      ell (SEAEtaParameters.sourceS ell) := by
  exact same_elliptic_kernel_eta_value τ ell prime index A B
    ((indexedCurveHom_ker_eq_matrix τ ell prime A).symm.trans
      (same.trans (indexedCurveHom_ker_eq_matrix τ ell prime B)))

end Cryptopals.SEAComplexMarkedIsogeny
