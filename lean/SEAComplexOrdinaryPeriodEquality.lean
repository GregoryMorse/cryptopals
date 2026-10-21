import SEAComplexQuotientPeriods
import Mathlib.Tactic

/-! Exact period lattice of an ordinary prime cyclic quotient. -/
namespace Cryptopals.SEAComplexOrdinaryPeriodEquality

open SEAComplexLatticeCoordinates
open SEAComplexLatticeIsogeny
open SEAComplexLatticeNormIndex
open SEAComplexQuotientPeriods
open SEAComplexPeriodPair
open SEAPrimeCyclicSubgroups

theorem base_periods_le_ordinary (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (r : Fin ell) :
    integerLattice τ ≤
      (basePeriodPair (ordinaryParameter τ ell r)).lattice.toAddSubgroup := by
  intro w hw
  obtain ⟨m, n, rfl⟩ := hw
  rw [Submodule.mem_toAddSubgroup, PeriodPair.mem_lattice]
  refine ⟨m - n * (r.val : ℤ), n * (ell : ℤ), ?_⟩
  simp only [basePeriodPair, ordinaryParameter]
  push_cast
  have ellNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast (NeZero.ne ell)
  field_simp
  ring

private theorem line_class_as_multiple (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] (r : Fin ell) (t : ZMod ell) :
    ((SEAComplexTorusQuotient.complexTorsionEquiv τ ell)
      (t * (r : ZMod ell), t)).val =
        t.val • QuotientAddGroup.mk' (integerLattice τ)
          (((r.val : ℂ) + (τ : ℂ)) / (ell : ℂ)) := by
  have cast : (t.val : ZMod ell) = t := ZMod.natCast_zmod_val t
  have vector : (t * (r : ZMod ell), t) =
      t.val • ((r : ZMod ell), (1 : ZMod ell)) := by
    ext <;> simp [nsmul_eq_mul, cast]
  rw [vector]
  rw [map_nsmul]
  change t.val • (((SEAComplexTorusQuotient.complexTorsionEquiv τ ell)
    ((r : ZMod ell), (1 : ZMod ell))).val) = _
  exact congrArg (t.val • ·) (analytic_generator_class τ ell r)

theorem ordinary_superlattice_le_periods (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (r : Fin ell) :
    (analyticSuperlatticeEquiv τ ell prime (some r)).val ≤
      (basePeriodPair (ordinaryParameter τ ell r)).lattice.toAddSubgroup := by
  intro w hw
  rw [analytic_superlattice_some_line] at hw
  change QuotientAddGroup.mk' (integerLattice τ) w ∈
    (((lineSubgroup (r : ZMod ell) 1).map
      (SEAComplexTorusQuotient.complexTorsionEquiv τ ell).toAddMonoidHom).map
      (SEAComplexTorusQuotient.complexTorsion τ ell).subtype) at hw
  obtain ⟨u, hu, huClass⟩ := hw
  obtain ⟨v, hv, hvClass⟩ := hu
  change ∃ t : ZMod ell, v = (t * (r : ZMod ell), t * 1) at hv
  obtain ⟨t, ht⟩ := hv
  have hv' : v = (t * (r : ZMod ell), t) := by simpa using ht
  let g : ℂ := ((r.val : ℂ) + (τ : ℂ)) / (ell : ℂ)
  have hclass : QuotientAddGroup.mk' (integerLattice τ) w =
      t.val • QuotientAddGroup.mk' (integerLattice τ) g := by
    calc
      QuotientAddGroup.mk' (integerLattice τ) w = u.val := huClass.symm
      _ = ((SEAComplexTorusQuotient.complexTorsionEquiv τ ell) v).val :=
        congrArg Subtype.val hvClass.symm
      _ = ((SEAComplexTorusQuotient.complexTorsionEquiv τ ell)
          (t * (r : ZMod ell), t)).val := by rw [hv']
      _ = t.val • QuotientAddGroup.mk' (integerLattice τ) g :=
        line_class_as_multiple τ ell r t
  have hclass' : QuotientAddGroup.mk' (integerLattice τ) w =
      QuotientAddGroup.mk' (integerLattice τ) (t.val • g) := by
    simpa only [map_nsmul] using hclass
  have hdiff : w - t.val • g ∈ integerLattice τ :=
    QuotientAddGroup.eq_iff_sub_mem.mp hclass'
  have hdiffK : w - t.val • g ∈
      (basePeriodPair (ordinaryParameter τ ell r)).lattice.toAddSubgroup :=
    base_periods_le_ordinary τ ell r hdiff
  have hgK : g ∈
      (basePeriodPair (ordinaryParameter τ ell r)).lattice.toAddSubgroup := by
    change g ∈ (basePeriodPair (ordinaryParameter τ ell r)).lattice
    simpa [g, basePeriodPair, ordinaryParameter, add_comm] using
      (basePeriodPair (ordinaryParameter τ ell r)).ω₂_mem_lattice
  have hsum := (basePeriodPair (ordinaryParameter τ ell r)).lattice.toAddSubgroup.add_mem
    hdiffK ((basePeriodPair (ordinaryParameter τ ell r)).lattice.toAddSubgroup.nsmul_mem
      hgK t.val)
  simpa only [sub_add_cancel] using hsum

theorem ordinary_period_lattice_eq_superlattice (τ : UpperHalfPlane)
    (ell : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (prime : Nat.Prime ell) (r : Fin ell) :
    (basePeriodPair (ordinaryParameter τ ell r)).lattice.toAddSubgroup =
      (analyticSuperlatticeEquiv τ ell prime (some r)).val := by
  exact le_antisymm (ordinary_period_lattice_le τ ell prime r)
    (ordinary_superlattice_le_periods τ ell prime r)

end Cryptopals.SEAComplexOrdinaryPeriodEquality
