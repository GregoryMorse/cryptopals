import SEAComplexQuotientPeriods
import Mathlib.Tactic

/-! The exceptional cyclic line has generator `1/ell`, giving the period
pair `(1/ell, τ)`. Its scaled parameter is `ell*τ`. -/
namespace Cryptopals.SEAComplexExceptionalPeriodEquality

open SEAComplexLatticeCoordinates
open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexPeriodPair
open SEAPrimeCyclicSubgroups

theorem exceptional_generator_class_coords (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] :
    ((SEAComplexTorusQuotient.complexTorsionEquiv τ ell)
      ((1 : ZMod ell), (0 : ZMod ell))).val =
      QuotientAddGroup.mk' (integerLattice τ)
        (latticeMap τ ((1/(ell : ℝ)), 0)) := by
  apply (SEAComplexTorusQuotient.complexTorusEquiv τ).injective
  rw [SEAComplexLatticeNormIndex.complex_torus_equiv_mk,
    SEAComplexLatticeNormIndex.complex_to_torus_lattice_map]
  change (SEAComplexTorusQuotient.complexTorusEquiv τ)
      ((SEAComplexTorusQuotient.complexTorusEquiv τ).symm
        (SEAComplexTorusQuotient.torusTorsionFullHom ell
          (SEAUnitTorusTorsion.torusTorsionEquiv ell
            ((1 : ZMod ell), (0 : ZMod ell))))) = _
  rw [AddEquiv.apply_symm_apply]
  change (ZMod.toAddCircle (1 : ZMod ell),
      ZMod.toAddCircle (0 : ZMod ell)) = _
  have one : ZMod.toAddCircle (1 : ZMod ell) =
      (((1 : ℝ)/(ell : ℝ)) : UnitAddCircle) := by
    simpa using (ZMod.toAddCircle_natCast (N := ell) 1)
  rw [one]
  simp

theorem exceptional_generator_class (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] :
    ((SEAComplexTorusQuotient.complexTorsionEquiv τ ell)
      ((1 : ZMod ell), (0 : ZMod ell))).val =
      QuotientAddGroup.mk' (integerLattice τ) ((1 : ℂ)/(ell : ℂ)) := by
  rw [← show latticeMap τ ((1/(ell : ℝ)), 0) =
      (1 : ℂ)/(ell : ℂ) by simp [latticeMap]]
  exact exceptional_generator_class_coords τ ell

noncomputable def exceptionalPeriodPair (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] : PeriodPair where
  ω₁ := (1 : ℂ)/(ell : ℂ)
  ω₂ := τ
  indep := by
    rw [linearIndependent_fin2]
    change (τ : ℂ) ≠ 0 ∧ ∀ a : ℝ,
      a • (τ : ℂ) ≠ (1 : ℂ)/(ell : ℂ)
    constructor
    · exact τ.ne_zero
    · intro a equal
      have mapped : latticeMap τ ((0 : ℝ), a) =
          latticeMap τ (1/(ell : ℝ), 0) := by
        simpa [latticeMap, smul_eq_mul] using equal
      have coords := lattice_map_injective τ mapped
      have impossible : (0 : ℝ) = 1/(ell : ℝ) :=
        congrArg Prod.fst coords
      have positive : (0 : ℝ) < 1/(ell : ℝ) := by
        positivity [NeZero.pos ell]
      exact (ne_of_lt positive) impossible

theorem base_periods_le_exceptional (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] :
    integerLattice τ ≤ (exceptionalPeriodPair τ ell).lattice.toAddSubgroup := by
  intro w hw
  obtain ⟨m, n, rfl⟩ := hw
  rw [Submodule.mem_toAddSubgroup, PeriodPair.mem_lattice]
  refine ⟨m * (ell : ℤ), n, ?_⟩
  simp only [exceptionalPeriodPair]
  push_cast
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (NeZero.ne ell)
  field_simp

theorem exceptional_generator_mem_superlattice (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) :
    (1 : ℂ)/(ell : ℂ) ∈
      (analyticSuperlatticeEquiv τ ell prime none).val := by
  rw [analytic_superlattice_is_lift, analytic_line_none]
  change QuotientAddGroup.mk' (integerLattice τ) ((1 : ℂ)/(ell : ℂ)) ∈
    (((lineSubgroup (1 : ZMod ell) 0).map
      (SEAComplexTorusQuotient.complexTorsionEquiv τ ell).toAddMonoidHom).map
      (SEAComplexTorusQuotient.complexTorsion τ ell).subtype)
  rw [← exceptional_generator_class τ ell]
  have source : ((1 : ZMod ell), (0 : ZMod ell)) ∈
      lineSubgroup (1 : ZMod ell) 0 := ⟨1, by simp⟩
  exact AddSubgroup.mem_map_of_mem _
    (AddSubgroup.mem_map_of_mem _ source)

theorem exceptional_period_lattice_le (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) :
    (exceptionalPeriodPair τ ell).lattice.toAddSubgroup ≤
      (analyticSuperlatticeEquiv τ ell prime none).val := by
  intro w hw
  rw [Submodule.mem_toAddSubgroup, PeriodPair.mem_lattice] at hw
  obtain ⟨m, n, hmn⟩ := hw
  have hτbase : (τ : ℂ) ∈ integerLattice τ :=
    ⟨0, 1, by simp⟩
  have hτ : (τ : ℂ) ∈
      (analyticSuperlatticeEquiv τ ell prime none).val :=
    (analyticSuperlatticeEquiv τ ell prime none).property.1 hτbase
  have hgen := exceptional_generator_mem_superlattice τ ell prime
  have hsum := (analyticSuperlatticeEquiv τ ell prime none).val.add_mem
    ((analyticSuperlatticeEquiv τ ell prime none).val.zsmul_mem hgen m)
    ((analyticSuperlatticeEquiv τ ell prime none).val.zsmul_mem hτ n)
  rw [← hmn]
  simpa [exceptionalPeriodPair, zsmul_eq_mul] using hsum

private theorem exceptional_line_class_as_multiple (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (t : ZMod ell) :
    ((SEAComplexTorusQuotient.complexTorsionEquiv τ ell)
      (t, (0 : ZMod ell))).val =
        t.val • QuotientAddGroup.mk' (integerLattice τ)
          ((1 : ℂ)/(ell : ℂ)) := by
  have cast : (t.val : ZMod ell) = t := ZMod.natCast_zmod_val t
  have vector : (t, (0 : ZMod ell)) =
      t.val • ((1 : ZMod ell), (0 : ZMod ell)) := by
    ext <;> simp [nsmul_eq_mul, cast]
  rw [vector, map_nsmul]
  change t.val • (((SEAComplexTorusQuotient.complexTorsionEquiv τ ell)
    ((1 : ZMod ell), (0 : ZMod ell))).val) = _
  exact congrArg (t.val • ·) (exceptional_generator_class τ ell)

theorem exceptional_superlattice_le_periods (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) :
    (analyticSuperlatticeEquiv τ ell prime none).val ≤
      (exceptionalPeriodPair τ ell).lattice.toAddSubgroup := by
  intro w hw
  rw [analytic_superlattice_is_lift, analytic_line_none] at hw
  change QuotientAddGroup.mk' (integerLattice τ) w ∈
    (((lineSubgroup (1 : ZMod ell) 0).map
      (SEAComplexTorusQuotient.complexTorsionEquiv τ ell).toAddMonoidHom).map
      (SEAComplexTorusQuotient.complexTorsion τ ell).subtype) at hw
  obtain ⟨u, hu, huClass⟩ := hw
  obtain ⟨v, hv, hvClass⟩ := hu
  change ∃ t : ZMod ell, v = (t * (1 : ZMod ell), t * 0) at hv
  obtain ⟨t, ht⟩ := hv
  have hv' : v = (t, (0 : ZMod ell)) := by simpa using ht
  let g : ℂ := (1 : ℂ)/(ell : ℂ)
  have hclass : QuotientAddGroup.mk' (integerLattice τ) w =
      t.val • QuotientAddGroup.mk' (integerLattice τ) g := by
    calc
      QuotientAddGroup.mk' (integerLattice τ) w = u.val := huClass.symm
      _ = ((SEAComplexTorusQuotient.complexTorsionEquiv τ ell) v).val :=
        congrArg Subtype.val hvClass.symm
      _ = ((SEAComplexTorusQuotient.complexTorsionEquiv τ ell)
          (t, (0 : ZMod ell))).val := by rw [hv']
      _ = t.val • QuotientAddGroup.mk' (integerLattice τ) g :=
        exceptional_line_class_as_multiple τ ell t
  have hclass' : QuotientAddGroup.mk' (integerLattice τ) w =
      QuotientAddGroup.mk' (integerLattice τ) (t.val • g) := by
    simpa only [map_nsmul] using hclass
  have hdiff : w - t.val • g ∈ integerLattice τ :=
    QuotientAddGroup.eq_iff_sub_mem.mp hclass'
  have hdiffK : w - t.val • g ∈
      (exceptionalPeriodPair τ ell).lattice.toAddSubgroup :=
    base_periods_le_exceptional τ ell hdiff
  have hgK : g ∈
      (exceptionalPeriodPair τ ell).lattice.toAddSubgroup := by
    change g ∈ (exceptionalPeriodPair τ ell).lattice
    simpa [g, exceptionalPeriodPair] using
      (exceptionalPeriodPair τ ell).ω₁_mem_lattice
  have hsum := (exceptionalPeriodPair τ ell).lattice.toAddSubgroup.add_mem
    hdiffK ((exceptionalPeriodPair τ ell).lattice.toAddSubgroup.nsmul_mem
      hgK t.val)
  simpa only [sub_add_cancel] using hsum

theorem exceptional_period_lattice_eq_superlattice (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) :
    (exceptionalPeriodPair τ ell).lattice.toAddSubgroup =
      (analyticSuperlatticeEquiv τ ell prime none).val := by
  exact le_antisymm (exceptional_period_lattice_le τ ell prime)
    (exceptional_superlattice_le_periods τ ell prime)

end Cryptopals.SEAComplexExceptionalPeriodEquality
