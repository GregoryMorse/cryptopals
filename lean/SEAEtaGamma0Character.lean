import SEAEtaGamma0Discriminant
import Mathlib.Topology.Separation.Connected
import Mathlib.Tactic

/-! Constancy of the eta quotient's finite transformation factor. The
discriminant identity first confines it to the twelfth roots of unity;
connectedness of the upper half-plane then makes it independent of `z`. -/
namespace Cryptopals.SEAEtaGamma0Character

open UpperHalfPlane
open scoped MatrixGroups

/-- A continuous complex-valued function on the upper half-plane taking
only twelfth-root values is constant. -/
theorem finite_root_continuous_const (f : ℍ → ℂ) (hf : Continuous f)
    (root : ∀ z, (f z)^12 = 1) (z w : ℍ) : f z = f w := by
  let roots := Polynomial.nthRootsFinset 12 (1 : ℂ)
  have rangeSubset : Set.range f ⊆ (roots : Set ℂ) := by
    rintro x ⟨z, rfl⟩
    exact (Polynomial.mem_nthRootsFinset (by norm_num) 1).mpr (root z)
  have rangeFinite : (Set.range f).Finite :=
    (Finset.finite_toSet roots).subset rangeSubset
  have rangePreconnected : IsPreconnected (Set.range f) := by
    simpa only [Set.image_univ] using
      isPreconnected_univ.image f hf.continuousOn
  have rangeSubsingleton : (Set.range f).Subsingleton := by
    by_contra h
    exact (rangePreconnected.infinite_of_nontrivial
      (Set.not_subsingleton_iff.mp h)) rangeFinite
  exact rangeSubsingleton ⟨z, rfl⟩ ⟨w, rfl⟩

/-- For each `A ∈ Γ₀(ell)`, the source eta quotient transforms by one
constant twelfth root of unity, independent of the upper-half-plane point. -/
theorem eta_factor_constant (ell s : ℕ) (positive : 0 < ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z w : ℍ) :
    SEAEtaHolomorphic.quotientOnH ell s (A • z) /
        SEAEtaHolomorphic.quotientOnH ell s z =
      SEAEtaHolomorphic.quotientOnH ell s (A • w) /
        SEAEtaHolomorphic.quotientOnH ell s w := by
  let f := SEAEtaHolomorphic.quotientOnH ell s
  have fContinuous : Continuous f :=
    (SEAEtaHolomorphic.quotient_holomorphic ell s positive).continuous
  have actionContinuous : Continuous (fun x : ℍ => A • x) := by
    simpa only [ModularGroup.sl_moeb] using
      (continuous_const_smul (A : GL (Fin 2) ℝ))
  have ratioContinuous : Continuous (fun x : ℍ => f (A • x) / f x) :=
    (fContinuous.comp actionContinuous).div fContinuous
      (fun x => SEAEtaHolomorphic.quotient_nonzero x ell s positive)
  exact finite_root_continuous_const _ ratioContinuous
    (fun x => SEAEtaGamma0Discriminant.eta_quotient_factor_twelfth
      ell s positive A member x) z w

/-- The constant is evaluated at the canonical point `i`. -/
noncomputable def etaFactor (ell s : ℕ) (A : SL(2, ℤ)) : ℂ :=
  SEAEtaHolomorphic.quotientOnH ell s (A • UpperHalfPlane.I) /
    SEAEtaHolomorphic.quotientOnH ell s UpperHalfPlane.I

theorem eta_factor_pow_twelve (ell s : ℕ) (positive : 0 < ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell) :
    (etaFactor ell s A)^12 = 1 := by
  exact SEAEtaGamma0Discriminant.eta_quotient_factor_twelfth
    ell s positive A member UpperHalfPlane.I

theorem eta_factor_transform (ell s : ℕ) (positive : 0 < ell)
    (A : SL(2, ℤ)) (member : A ∈ CongruenceSubgroup.Gamma0 ell)
    (z : ℍ) :
    SEAEtaHolomorphic.quotientOnH ell s (A • z) =
      etaFactor ell s A * SEAEtaHolomorphic.quotientOnH ell s z := by
  have h := eta_factor_constant ell s positive A member z UpperHalfPlane.I
  rw [div_eq_iff (SEAEtaHolomorphic.quotient_nonzero z ell s positive)] at h
  exact h

/-- The constant factors form a genuine multiplicative character on
`Γ₀(ell)`; no choice of a representative upper-half-plane point remains. -/
theorem eta_factor_mul (ell s : ℕ) (positive : 0 < ell)
    (A B : SL(2, ℤ))
    (memberA : A ∈ CongruenceSubgroup.Gamma0 ell)
    (memberB : B ∈ CongruenceSubgroup.Gamma0 ell) :
    etaFactor ell s (A * B) = etaFactor ell s A * etaFactor ell s B := by
  have memberAB : A * B ∈ CongruenceSubgroup.Gamma0 ell :=
    (CongruenceSubgroup.Gamma0 ell).mul_mem memberA memberB
  have eqn : etaFactor ell s (A * B) *
      SEAEtaHolomorphic.quotientOnH ell s UpperHalfPlane.I =
      (etaFactor ell s A * etaFactor ell s B) *
        SEAEtaHolomorphic.quotientOnH ell s UpperHalfPlane.I := by
    calc
      _ = SEAEtaHolomorphic.quotientOnH ell s
          ((A * B) • UpperHalfPlane.I) :=
        (eta_factor_transform ell s positive (A * B) memberAB UpperHalfPlane.I).symm
      _ = SEAEtaHolomorphic.quotientOnH ell s
          (A • (B • UpperHalfPlane.I)) := by rw [mul_smul]
      _ = etaFactor ell s A *
          SEAEtaHolomorphic.quotientOnH ell s (B • UpperHalfPlane.I) :=
        eta_factor_transform ell s positive A memberA _
      _ = _ := by rw [eta_factor_transform ell s positive B memberB]; ring
  exact mul_right_cancel₀
    (SEAEtaHolomorphic.quotient_nonzero UpperHalfPlane.I ell s positive) eqn

/-- The eta multiplier is now a character into the multiplicative monoid
of complex numbers. Its values are nonzero twelfth roots of unity. -/
noncomputable def etaCharacter (ell s : ℕ) (positive : 0 < ell) :
    CongruenceSubgroup.Gamma0 ell →* ℂ where
  toFun A := etaFactor ell s A.val
  map_one' := by
    simp [etaFactor,
      SEAEtaHolomorphic.quotient_nonzero UpperHalfPlane.I ell s positive]
  map_mul' A B := by
    exact eta_factor_mul ell s positive A.val B.val A.property B.property

theorem eta_character_pow_twelve (ell s : ℕ) (positive : 0 < ell)
    (A : CongruenceSubgroup.Gamma0 ell) :
    (etaCharacter ell s positive A)^12 = 1 :=
  eta_factor_pow_twelve ell s positive A.val A.property

theorem translation_mem_gamma0 (ell : ℕ) :
    ModularGroup.T ∈ CongruenceSubgroup.Gamma0 ell := by
  apply CongruenceSubgroup.Gamma0_mem.mpr
  simp [ModularGroup.T]

/-- The source exponent makes this now-constant character trivial at `T`. -/
theorem source_eta_character_T (ell : ℕ) (positive : 0 < ell) :
    etaCharacter ell (SEAEtaParameters.sourceS ell) positive
      ⟨ModularGroup.T, translation_mem_gamma0 ell⟩ = 1 := by
  unfold etaCharacter etaFactor
  change SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
      (ModularGroup.T • UpperHalfPlane.I) /
      SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
        UpperHalfPlane.I = 1
  rw [SEAEtaGamma0Discriminant.source_eta_quotient_T ell positive]
  exact div_self (SEAEtaHolomorphic.quotient_nonzero UpperHalfPlane.I
    ell (SEAEtaParameters.sourceS ell) positive)

end Cryptopals.SEAEtaGamma0Character
