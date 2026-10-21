import SEAComplexLatticeIsogeny
import SEAEtaAnalyticNorm
import Mathlib.Tactic

/-! The ordinary analytic conjugate at `(τ+r)/ell` uses the torsion direction
`(r, 1)`. Our prime-coset representative uses `(r, -1)`, so the two
conventions differ by `r ↦ -r`. This module makes that permutation explicit
and reindexes the proved analytic norm over the actual prime-index
superlattices. It does not prove an eta-value formula on those quotients. -/
namespace Cryptopals.SEAComplexLatticeNormIndex

open SEAEtaPrimeCosets SEAEtaCosetCyclicSubgroup
open SEAPrimeCyclicSubgroups SEAPrimeProjectiveLines
open SEAComplexLatticeIsogeny
open SEAComplexLatticeCoordinates

theorem complex_torus_equiv_mk (τ : UpperHalfPlane) (w : ℂ) :
    SEAComplexTorusQuotient.complexTorusEquiv τ
      (QuotientAddGroup.mk' (integerLattice τ) w) =
        SEAComplexTorusQuotient.complexToTorus τ w := by
  rfl

theorem complex_to_torus_lattice_map (τ : UpperHalfPlane)
    (a b : ℝ) :
    SEAComplexTorusQuotient.complexToTorus τ (latticeMap τ (a, b)) =
      ((a : UnitAddCircle), (b : UnitAddCircle)) := by
  change SEAComplexTorusQuotient.realToTorus
      ((latticeEquiv τ).symm ((latticeEquiv τ) (a, b))) = _
  rw [AddEquiv.symm_apply_apply]
  rfl

theorem analytic_generator_class_coords (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (r : Fin ell) :
    ((SEAComplexTorusQuotient.complexTorsionEquiv τ ell)
      ((r : ZMod ell), (1 : ZMod ell))).val =
      QuotientAddGroup.mk' (integerLattice τ)
        (latticeMap τ (((r : ℝ)/(ell : ℝ)), 1/(ell : ℝ))) := by
  apply (SEAComplexTorusQuotient.complexTorusEquiv τ).injective
  rw [complex_torus_equiv_mk, complex_to_torus_lattice_map]
  change (SEAComplexTorusQuotient.complexTorusEquiv τ)
      ((SEAComplexTorusQuotient.complexTorusEquiv τ).symm
        (SEAComplexTorusQuotient.torusTorsionFullHom ell
          (SEAUnitTorusTorsion.torusTorsionEquiv ell
            ((r : ZMod ell), (1 : ZMod ell))))) = _
  rw [AddEquiv.apply_symm_apply]
  change (((SEAUnitTorusTorsion.circleTorsionEquiv ell)
        (r : ZMod ell)).val,
      ((SEAUnitTorusTorsion.circleTorsionEquiv ell)
        (1 : ZMod ell)).val) = _
  change (ZMod.toAddCircle (r : ZMod ell),
      ZMod.toAddCircle (1 : ZMod ell)) = _
  rw [ZMod.toAddCircle_natCast (N := ell) r.val]
  have one : ZMod.toAddCircle (1 : ZMod ell) =
      (((1 : ℝ)/(ell : ℝ)) : UnitAddCircle) := by
    simpa using (ZMod.toAddCircle_natCast (N := ell) 1)
  rw [one]

theorem lattice_map_analytic_argument (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (r : Fin ell) :
    latticeMap τ (((r : ℝ)/(ell : ℝ)), 1/(ell : ℝ)) =
      ((r.val : ℂ) + (τ : ℂ))/(ell : ℂ) := by
  simp only [latticeMap, AddMonoidHom.coe_mk, ZeroHom.coe_mk,
    Complex.ofReal_div, Complex.ofReal_natCast, Complex.ofReal_one]
  ring

theorem analytic_generator_class (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (r : Fin ell) :
    ((SEAComplexTorusQuotient.complexTorsionEquiv τ ell)
      ((r : ZMod ell), (1 : ZMod ell))).val =
      QuotientAddGroup.mk' (integerLattice τ)
        (((r.val : ℂ) + (τ : ℂ))/(ell : ℂ)) := by
  rw [← lattice_map_analytic_argument τ ell r]
  exact analytic_generator_class_coords τ ell r

noncomputable def negFinEquiv (ell : ℕ) [NeZero ell] : Fin ell ≃ Fin ell :=
  (((ZMod.finEquiv ell).toEquiv).trans (Equiv.neg (ZMod ell))).trans
    (ZMod.finEquiv ell).toEquiv.symm

noncomputable def negIndexEquiv (ell : ℕ) [NeZero ell] :
    Option (Fin ell) ≃ Option (Fin ell) :=
  Equiv.optionCongr (negFinEquiv ell)

theorem neg_fin_cast (ell : ℕ) [NeZero ell] (r : Fin ell) :
    (ZMod.finEquiv ell (negFinEquiv ell r)) =
      -(ZMod.finEquiv ell r) := by
  simp [negFinEquiv]

private theorem fin_equiv_cast (ell : ℕ) [NeZero ell] (r : Fin ell) :
    ZMod.finEquiv ell r = (r : ZMod ell) := by
  cases ell with
  | zero => exact (NeZero.ne 0 rfl).elim
  | succ n =>
      change (show ZMod (n+1) from r) =
        ((show ZMod (n+1) from r).val : ZMod (n+1))
      exact (ZMod.natCast_zmod_val (show ZMod (n+1) from r)).symm

noncomputable def analyticLineEquiv (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :
    Option (Fin ell) ≃ ProjectiveLines (ZMod ell) :=
  (negIndexEquiv ell).trans (indexLineEquiv ell prime)

theorem analytic_line_none (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :
    (analyticLineEquiv ell prime none).val =
      lineSubgroup (1 : ZMod ell) 0 := by
  simp only [analyticLineEquiv, Equiv.trans_apply, negIndexEquiv,
    Equiv.optionCongr_apply, indexLineEquiv, cosetLineEquiv,
    Equiv.symm_apply_apply, Option.map_none]
  change (lineOfCoordinate (none : Option (ZMod ell))).val =
    lineSubgroup (1 : ZMod ell) 0
  rfl

/-- The positive-sign analytic parameter belongs to the line `(r, 1)`,
not the ordinary coset representative's raw first-column line `(r, -1)`. -/
theorem analytic_line_some (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) (r : Fin ell) :
    (analyticLineEquiv ell prime (some r)).val =
      lineSubgroup (r : ZMod ell) 1 := by
  simp only [analyticLineEquiv, Equiv.trans_apply, negIndexEquiv,
    Equiv.optionCongr_apply, indexLineEquiv, cosetLineEquiv,
    Equiv.symm_apply_apply, Option.map_some]
  change (lineOfCoordinate
      (some (ZMod.finEquiv ell (negFinEquiv ell r)))).val =
    lineSubgroup (r : ZMod ell) 1
  change lineSubgroup (ZMod.finEquiv ell (negFinEquiv ell r))
      (-1 : ZMod ell) = lineSubgroup (r : ZMod ell) 1
  rw [neg_fin_cast, fin_equiv_cast]
  apply (lineSubgroup_eq_iff_sameLine _ _ _ _ (by simp)).mpr
  refine ⟨-1, by simp, ?_, ?_⟩ <;> simp

noncomputable def analyticSuperlatticeEquiv (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) :
    Option (Fin ell) ≃ PrimeSuperlattices τ ell :=
  ((negIndexEquiv ell).trans (primeCosetEquiv ell prime)).trans
    (cosetPrimeSuperlatticeEquiv τ ell prime)

noncomputable instance (τ : UpperHalfPlane) (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] : Fintype (PrimeSuperlattices τ ell) :=
  Fintype.ofEquiv (Option (Fin ell))
    (analyticSuperlatticeEquiv τ ell Fact.out)

theorem analytic_superlattice_is_lift (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (index : Option (Fin ell)) :
    (analyticSuperlatticeEquiv τ ell prime index).val =
      liftedLattice τ
        (((analyticLineEquiv ell prime index).val.map
          (SEAComplexTorusQuotient.complexTorsionEquiv τ ell).toAddMonoidHom).map
          (SEAComplexTorusQuotient.complexTorsion τ ell).subtype) := by
  rfl

theorem analytic_superlattice_some_line (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (r : Fin ell) :
    (analyticSuperlatticeEquiv τ ell prime (some r)).val =
      liftedLattice τ
        (((lineSubgroup (r : ZMod ell) 1).map
          (SEAComplexTorusQuotient.complexTorsionEquiv τ ell).toAddMonoidHom).map
          (SEAComplexTorusQuotient.complexTorsion τ ell).subtype) := by
  rw [analytic_superlattice_is_lift, analytic_line_some]

/-- The analytic ordinary argument is a genuine generator of the quotient's
superlattice. This is the concrete sign check behind the index permutation. -/
theorem analytic_argument_mem_superlattice (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (r : Fin ell) :
    ((r.val : ℂ) + (τ : ℂ))/(ell : ℂ) ∈
      (analyticSuperlatticeEquiv τ ell prime (some r)).val := by
  rw [analytic_superlattice_some_line]
  change QuotientAddGroup.mk' (integerLattice τ)
      (((r.val : ℂ) + (τ : ℂ))/(ell : ℂ)) ∈
        (((lineSubgroup (r : ZMod ell) 1).map
          (SEAComplexTorusQuotient.complexTorsionEquiv τ ell).toAddMonoidHom).map
          (SEAComplexTorusQuotient.complexTorsion τ ell).subtype)
  rw [← analytic_generator_class τ ell r]
  have source : ((r : ZMod ell), (1 : ZMod ell)) ∈
      lineSubgroup (r : ZMod ell) 1 := ⟨1, by simp⟩
  exact AddSubgroup.mem_map_of_mem _
    (AddSubgroup.mem_map_of_mem _ source)

/-- Newton's completed eta polynomial is indexed by every prime-index
superlattice, with multiplicity retained even when analytic values coincide.
The quotient-value interpretation remains a separate obligation. -/
theorem assembled_finite_generator_eq_superlattice_norm
    (zeta : ℂˣ) (ell verificationTerms : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (primitive : IsPrimitiveRoot zeta ell) (τ : UpperHalfPlane) :
    SEAEtaNewton.assemble
      (fun i => ∑ k ∈ Finset.range (SEAEtaPolynomialSeries.sourceWeight ell i+1),
        SEAEtaFiniteGeneratorBridge.finiteExtractedCoefficient
          zeta ell i verificationTerms k *
          (SEAEtaJAnalytic.analyticJQuotient τ)^(
            SEAEtaPolynomialSeries.sourceWeight ell i-k)) (ell+1) =
      ∏ M : PrimeSuperlattices τ ell,
        (Polynomial.X - Polynomial.C
          (SEAEtaAnalyticNorm.conjugate ell τ
            ((analyticSuperlatticeEquiv τ ell prime).symm M))) := by
  rw [SEAEtaAnalyticNorm.assembled_finite_generator_eq_conjugate_norm
    zeta ell verificationTerms prime primitive τ]
  let e := analyticSuperlatticeEquiv τ ell prime
  have reindex := Equiv.prod_comp e
    (fun M : PrimeSuperlattices τ ell =>
      Polynomial.X - Polynomial.C
        (SEAEtaAnalyticNorm.conjugate ell τ (e.symm M)))
  simpa only [e, Equiv.symm_apply_apply] using reindex

end Cryptopals.SEAComplexLatticeNormIndex
