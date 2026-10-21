import SEAEtaCosetProjective
import SEAPrimeCyclicSubgroups
import SEAEtaAnalyticNorm
import Mathlib.Tactic

/-! The eta trace's prime-level right cosets classify precisely the scalar-
generated order-`ell` subgroups of the abstract two-dimensional prime torsion
module. This is a bijection of index sets; the analytic/elliptic fiber and
its value-preserving correspondence remain separate geometric obligations. -/
namespace Cryptopals.SEAEtaCosetCyclicSubgroup

open SEAEtaPrimeCosets SEAEtaCosetProjective SEAPrimeProjectiveLines
open SEAPrimeCyclicSubgroups
open scoped MatrixGroups

private theorem fin_equiv_cast (ell : ℕ) [NeZero ell] (r : Fin ell) :
    (ZMod.finEquiv ell r) = (r.val : ZMod ell) := by
  cases ell with
  | zero => exact (NeZero.ne 0 rfl).elim
  | succ n =>
      change (show ZMod (n+1) from r) =
        ((show ZMod (n+1) from r).val : ZMod (n+1))
      exact (ZMod.natCast_zmod_val (show ZMod (n+1) from r)).symm

noncomputable def cosetLineEquiv (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) :
    (SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell) ≃
      ProjectiveLines (ZMod ell) :=
  (primeCosetEquiv ell prime).symm |>.trans
    ((Equiv.optionCongr (ZMod.finEquiv ell).toEquiv).trans
      (coordinateLineEquiv (F := ZMod ell)))

theorem coset_line_eq_first_column_coordinate (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) (A : SL(2, ℤ)) :
    cosetLineEquiv ell prime
      (⟦A⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell) =
        lineOfCoordinate (firstColumnCoordinate ell A) := by
  have h := coset_coordinate_eq_first_column ell prime A
  unfold cosetLineEquiv
  change lineOfCoordinate
    (Option.map (ZMod.finEquiv ell)
      ((primeCosetEquiv ell prime).symm
        (⟦A⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell))) = _
  have mapped :
      Option.map (ZMod.finEquiv ell)
        ((primeCosetEquiv ell prime).symm
          (⟦A⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell)) =
      Option.map (fun r : Fin ell => (r.val : ZMod ell))
        ((primeCosetEquiv ell prime).symm
          (⟦A⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell)) := by
    cases (primeCosetEquiv ell prime).symm
      (⟦A⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell) with
    | none => rfl
    | some r => simp [fin_equiv_cast]
  rw [mapped, ← h]

theorem first_column_nonzero (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (A : SL(2, ℤ)) :
    (A 0 0 : ZMod ell) ≠ 0 ∨ (A 1 0 : ZMod ell) ≠ 0 := by
  have determinant :
      (A 0 0 : ZMod ell) * (A 1 1 : ZMod ell) -
        (A 0 1 : ZMod ell) * (A 1 0 : ZMod ell) = 1 := by
    have hdet := congrArg (fun n : ℤ => (n : ZMod ell)) A.det_coe
    simpa only [Matrix.det_fin_two, Int.cast_sub, Int.cast_mul,
      Int.cast_one] using hdet
  by_contra h
  obtain ⟨ha, hc⟩ := not_or.mp h
  have ha0 : (A 0 0 : ZMod ell) = 0 := not_not.mp ha
  have hc0 : (A 1 0 : ZMod ell) = 0 := not_not.mp hc
  rw [ha0, hc0] at determinant
  norm_num at determinant

theorem coset_line_eq_first_column (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) (A : SL(2, ℤ)) :
    (cosetLineEquiv ell prime
      (⟦A⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell)).val =
      lineSubgroup (A 0 0 : ZMod ell) (A 1 0 : ZMod ell) := by
  rw [coset_line_eq_first_column_coordinate ell prime A]
  change lineSubgroup
    (representative (firstColumnCoordinate ell A)).1
    (representative (firstColumnCoordinate ell A)).2 = _
  symm
  obtain ⟨t, ht, hx, hy⟩ := normalize
    (A 0 0 : ZMod ell) (A 1 0 : ZMod ell) (first_column_nonzero ell A)
  exact (lineSubgroup_eq_iff_sameLine _ _ _ _
    (first_column_nonzero ell A)).mpr ⟨t, ht, hx, hy⟩

theorem coset_line_card (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) (A : SL(2, ℤ)) :
    Nat.card (cosetLineEquiv ell prime
      (⟦A⟧ : SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell)).val = ell := by
  rw [coset_line_eq_first_column ell prime A]
  exact prime_line_subgroup_card ell _ _ (first_column_nonzero ell A)

/-- The same bijection, starting at the concrete ordinary/Fricke conjugate
indices rather than the intermediate right-coset quotient. -/
noncomputable def indexLineEquiv (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell) :
    Option (Fin ell) ≃ ProjectiveLines (ZMod ell) :=
  (primeCosetEquiv ell prime).trans (cosetLineEquiv ell prime)

noncomputable instance (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] : Fintype (ProjectiveLines (ZMod ell)) :=
  Fintype.ofEquiv (Option (ZMod ell))
    (coordinateLineEquiv (F := ZMod ell))

noncomputable def subgroupConjugate (ell : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)] (prime : Nat.Prime ell)
    (z : UpperHalfPlane) (G : ProjectiveLines (ZMod ell)) : ℂ :=
  SEAEtaAnalyticNorm.conjugate ell z ((indexLineEquiv ell prime).symm G)

/-- The assembled eta polynomial is a product indexed by all modeled
order-`ell` subgroups, with each index retained even when two conjugate
values coincide. The value-preserving elliptic-isogeny interpretation is
not asserted here. -/
theorem assembled_finite_generator_eq_subgroup_norm
    (zeta : ℂˣ) (ell verificationTerms : ℕ) [NeZero ell]
    [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (primitive : IsPrimitiveRoot zeta ell)
    (z : UpperHalfPlane) :
    SEAEtaNewton.assemble
      (fun i => ∑ k ∈ Finset.range (SEAEtaPolynomialSeries.sourceWeight ell i+1),
        SEAEtaFiniteGeneratorBridge.finiteExtractedCoefficient
          zeta ell i verificationTerms k *
          (SEAEtaJAnalytic.analyticJQuotient z)^(
            SEAEtaPolynomialSeries.sourceWeight ell i-k)) (ell+1) =
      ∏ G : ProjectiveLines (ZMod ell),
        (Polynomial.X-Polynomial.C (subgroupConjugate ell prime z G)) := by
  rw [SEAEtaAnalyticNorm.assembled_finite_generator_eq_conjugate_norm
    zeta ell verificationTerms prime primitive z]
  let e := indexLineEquiv ell prime
  have reindex := (Equiv.prod_comp e
    (fun G : ProjectiveLines (ZMod ell) =>
      Polynomial.X-Polynomial.C (subgroupConjugate ell prime z G)))
  simpa only [subgroupConjugate, e, Equiv.symm_apply_apply] using reindex

end Cryptopals.SEAEtaCosetCyclicSubgroup
