import SEAComplexWeierstrassDifferential
import Mathlib.GroupTheory.Coset.Basic

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! Decompose absolutely convergent lattice Eisenstein sums over the
finite quotient by a sublattice. This is the analytic distribution step
needed to identify normalized lattice quotients with Vélu's finite sums. -/
namespace Cryptopals.SEAComplexLatticeDistribution59

open SEAComplexPeriodPair SEAComplexWeierstrassDifferential
open scoped Topology

def sourceSubgroup (L M : PeriodPair) : AddSubgroup M.lattice :=
  L.lattice.toAddSubgroup.comap M.lattice.toAddSubgroup.subtype

abbrev Cosets (L M : PeriodPair) := M.lattice ⧸ sourceSubgroup L M

noncomputable def latticeCosetEquiv (L M : PeriodPair)
    (inclusion : L.lattice ≤ M.lattice) :
    Cosets L M × L.lattice ≃ M.lattice := by
  classical
  let insert : Cosets L M × L.lattice → M.lattice := fun pair =>
    pair.1.out + ⟨pair.2, inclusion pair.2.property⟩
  apply Equiv.ofBijective insert
  constructor
  · intro first second equal
    have quotientEqual : first.1 = second.1 := by
      have mapped := congrArg (QuotientAddGroup.mk' (sourceSubgroup L M)) equal
      have zero (point : L.lattice) :
          QuotientAddGroup.mk' (sourceSubgroup L M)
            (⟨point, inclusion point.property⟩ : M.lattice) = 0 := by
        exact (QuotientAddGroup.eq_zero_iff _).mpr point.property
      simpa only [insert, map_add, zero, add_zero, QuotientAddGroup.mk'_apply,
        Quotient.out_eq'] using mapped
    apply Prod.ext quotientEqual
    have latticeEqual := congrArg Subtype.val equal
    change (first.1.out : ℂ) + (first.2 : ℂ) =
      (second.1.out : ℂ) + (second.2 : ℂ) at latticeEqual
    rw [quotientEqual] at latticeEqual
    exact Subtype.ext (add_left_cancel latticeEqual)
  · intro point
    let q : Cosets L M := QuotientAddGroup.mk' (sourceSubgroup L M) point
    have difference : point - q.out ∈ sourceSubgroup L M := by
      apply QuotientAddGroup.eq_iff_sub_mem.mp
      exact (Quotient.out_eq' q).symm
    let rest : L.lattice := ⟨(point : ℂ) - (q.out : ℂ), difference⟩
    refine ⟨(q, rest), ?_⟩
    apply Subtype.ext
    change (q.out : ℂ) + ((point : ℂ) - (q.out : ℂ)) = (point : ℂ)
    abel

theorem latticeCosetEquiv_coe (L M : PeriodPair)
    (inclusion : L.lattice ≤ M.lattice) (pair : Cosets L M × L.lattice) :
    (latticeCosetEquiv L M inclusion pair : ℂ) =
      (pair.1.out : ℂ) + (pair.2 : ℂ) := rfl

/-- Every term of the larger lattice is included exactly once. The
absolute convergence proof justifies exchanging the finite coset sum and
the infinite source-lattice sums. -/
theorem eisenstein_sum_over_cosets (L M : PeriodPair)
    (inclusion : L.lattice ≤ M.lattice) [Fintype (Cosets L M)]
    (k : Nat) (convergent : 2 < k) :
    M.G k = ∑ q : Cosets L M, L.sumInvPow (-(q.out : ℂ)) k := by
  let e := latticeCosetEquiv L M inclusion
  have summable : Summable (fun pair : Cosets L M × L.lattice =>
      (((pair.1.out : ℂ) + (pair.2 : ℂ)) ^ k)⁻¹) := by
    have target : Summable (fun point : M.lattice => ((point : ℂ) ^ k)⁻¹) := by
      simpa only [sub_zero] using (M.hasSum_sumInvPow 0 convergent).summable
    have transferred := e.summable_iff.mpr target
    change Summable (fun pair => (((e pair : M.lattice) : ℂ) ^ k)⁻¹) at transferred
    simpa only [e, latticeCosetEquiv_coe] using transferred
  calc
    M.G k = ∑' pair : Cosets L M × L.lattice,
        (((pair.1.out : ℂ) + (pair.2 : ℂ)) ^ k)⁻¹ := by
      simpa only [PeriodPair.G, e, latticeCosetEquiv_coe] using
        (e.tsum_eq (fun point : M.lattice => ((point : ℂ) ^ k)⁻¹)).symm
    _ = ∑' q : Cosets L M, ∑' point : L.lattice,
        (((q.out : ℂ) + (point : ℂ)) ^ k)⁻¹ := summable.tsum_prod
    _ = ∑ q : Cosets L M, L.sumInvPow (-(q.out : ℂ)) k := by
      simp only [PeriodPair.sumInvPow, sub_neg_eq_add, add_comm, tsum_fintype]

theorem normalized_inverse_fourth_power (z : UpperHalfPlane)
    (x : ℂ) (regular : x ∉ (basePeriodPair z).lattice) :
    (basePeriodPair z).sumInvPow x 4 =
      (basePeriodPair z).weierstrassP x ^ 2 - (basePeriodPair z).g₂ / 12 := by
  have series := (basePeriodPair z).iteratedDeriv_weierstrassPExcept_self x (n := 2)
  rw [(basePeriodPair z).weierstrassPExcept_of_notMem x regular] at series
  norm_num only [iteratedDeriv_succ, iteratedDeriv_zero, Function.comp_apply,
    Nat.factorial, Nat.cast_ofNat, Nat.reduceAdd, reduceIte] at series
  rw [(basePeriodPair z).deriv_weierstrassP] at series
  rw [normalized_second_derivative z x regular] at series
  linear_combination (1 / 6 : ℂ) * series.symm

theorem normalized_fourth_derivative (z : UpperHalfPlane)
    (x : ℂ) (regular : x ∉ (basePeriodPair z).lattice) :
    deriv (deriv (deriv (basePeriodPair z).derivWeierstrassP)) x =
      120 * (basePeriodPair z).weierstrassP x ^ 3 -
        18 * (basePeriodPair z).g₂ * (basePeriodPair z).weierstrassP x -
          12 * (basePeriodPair z).g₃ := by
  let L := basePeriodPair z
  have hp : HasDerivAt L.weierstrassP (L.derivWeierstrassP x) x := by
    have h := (L.analyticOnNhd_weierstrassP x regular).differentiableAt.hasDerivAt
    simpa only [L.deriv_weierstrassP] using h
  have hdp : HasDerivAt L.derivWeierstrassP
      (6 * L.weierstrassP x ^ 2 - L.g₂ / 2) x := by
    have h := (L.analyticOnNhd_derivWeierstrassP x regular).differentiableAt.hasDerivAt
    simpa only [L, normalized_second_derivative z x regular] using h
  have near : (fun w => deriv (deriv L.derivWeierstrassP) w) =ᶠ[𝓝 x]
      (fun w => 12 * (L.weierstrassP w * L.derivWeierstrassP w)) := by
    filter_upwards [L.isClosed_lattice.isOpen_compl.mem_nhds regular] with w hw
    simpa only [mul_assoc] using normalized_third_derivative z w hw
  rw [near.deriv_eq]
  have evaluated := ((hp.mul hdp).const_mul 12).deriv
  simp only [Pi.mul_apply] at evaluated
  rw [evaluated]
  have cubic := L.derivWeierstrassP_sq x regular
  dsimp only [L] at cubic ⊢
  linear_combination 12 * cubic

theorem normalized_inverse_sixth_power (z : UpperHalfPlane)
    (x : ℂ) (regular : x ∉ (basePeriodPair z).lattice) :
    (basePeriodPair z).sumInvPow x 6 =
      (basePeriodPair z).weierstrassP x ^ 3 -
        3 * (basePeriodPair z).g₂ * (basePeriodPair z).weierstrassP x / 20 -
          (basePeriodPair z).g₃ / 10 := by
  have series := (basePeriodPair z).iteratedDeriv_weierstrassPExcept_self x (n := 4)
  rw [(basePeriodPair z).weierstrassPExcept_of_notMem x regular] at series
  norm_num only [iteratedDeriv_succ, iteratedDeriv_zero, Function.comp_apply,
    Nat.factorial, Nat.cast_ofNat, Nat.reduceAdd, reduceIte] at series
  rw [(basePeriodPair z).deriv_weierstrassP] at series
  rw [normalized_fourth_derivative z x regular] at series
  linear_combination (1 / 120 : ℂ) * series.symm

theorem inverse_power_sum_periodic (L : PeriodPair) (x : ℂ)
    (period : L.lattice) (k : Nat) :
    L.sumInvPow (x + period) k = L.sumInvPow x k := by
  calc
    L.sumInvPow (x + period) k = ∑' point : L.lattice,
        ((((point + period : L.lattice) : ℂ) - (x + period)) ^ k)⁻¹ :=
      ((Equiv.addRight period).tsum_eq _).symm
    _ = L.sumInvPow x k := by
      simp only [Submodule.coe_add, add_sub_add_right_eq_sub, PeriodPair.sumInvPow]

theorem zero_coset_power_sum (L M : PeriodPair) (k : Nat) :
    L.sumInvPow (-((0 : Cosets L M).out : ℂ)) k = L.G k := by
  have member : (0 : Cosets L M).out ∈ sourceSubgroup L M :=
    (QuotientAddGroup.eq_zero_iff _).mp (Quotient.out_eq' (0 : Cosets L M))
  let period : L.lattice := ⟨-((0 : Cosets L M).out : ℂ), L.lattice.neg_mem member⟩
  simpa only [zero_add, period, PeriodPair.sumInvPow_zero] using
    inverse_power_sum_periodic L 0 period k

theorem nonzero_coset_regular (L M : PeriodPair)
    (q : Cosets L M) (nonzero : q ≠ 0) : -(q.out : ℂ) ∉ L.lattice := by
  intro member
  have positive : (q.out : ℂ) ∈ L.lattice := (neg_mem_iff).mp member
  have zero : (QuotientAddGroup.mk' (sourceSubgroup L M)) q.out = 0 :=
    (QuotientAddGroup.eq_zero_iff _).mpr positive
  exact nonzero ((Quotient.out_eq' q).symm.trans zero)

theorem quotient_g2_finite_sum (z : UpperHalfPlane) (M : PeriodPair)
    (inclusion : (basePeriodPair z).lattice ≤ M.lattice)
    [Fintype (Cosets (basePeriodPair z) M)] [DecidableEq (Cosets (basePeriodPair z) M)] :
    M.g₂ = (basePeriodPair z).g₂ +
      ∑ q ∈ (Finset.univ : Finset (Cosets (basePeriodPair z) M)).erase 0,
        (60 * (basePeriodPair z).weierstrassP (-(q.out : ℂ)) ^ 2 -
          5 * (basePeriodPair z).g₂) := by
  classical
  let L := basePeriodPair z
  let f : Cosets L M → ℂ := fun q => L.sumInvPow (-(q.out : ℂ)) 4
  have split : (∑ q : Cosets L M, f q) =
      L.G 4 + ∑ q ∈ (Finset.univ : Finset (Cosets L M)).erase 0, f q := by
    rw [← Finset.sum_erase_add _ _ (Finset.mem_univ (0 : Cosets L M))]
    rw [show f 0 = L.G 4 from zero_coset_power_sum L M 4]
    exact add_comm _ _
  rw [PeriodPair.g₂, eisenstein_sum_over_cosets L M inclusion 4 (by decide)]
  change 60 * (∑ q : Cosets L M, f q) = _
  rw [split, mul_add, Finset.mul_sum]
  congr 1
  apply Finset.sum_congr rfl
  intro q member
  have regular := nonzero_coset_regular L M q (Finset.mem_erase.mp member).1
  rw [show f q = L.weierstrassP (-(q.out : ℂ)) ^ 2 - L.g₂ / 12 from
    normalized_inverse_fourth_power z _ regular]
  ring

theorem quotient_g3_finite_sum (z : UpperHalfPlane) (M : PeriodPair)
    (inclusion : (basePeriodPair z).lattice ≤ M.lattice)
    [Fintype (Cosets (basePeriodPair z) M)] [DecidableEq (Cosets (basePeriodPair z) M)] :
    M.g₃ = (basePeriodPair z).g₃ +
      ∑ q ∈ (Finset.univ : Finset (Cosets (basePeriodPair z) M)).erase 0,
        (140 * (basePeriodPair z).weierstrassP (-(q.out : ℂ)) ^ 3 -
          21 * (basePeriodPair z).g₂ * (basePeriodPair z).weierstrassP (-(q.out : ℂ)) -
            14 * (basePeriodPair z).g₃) := by
  classical
  let L := basePeriodPair z
  let f : Cosets L M → ℂ := fun q => L.sumInvPow (-(q.out : ℂ)) 6
  have split : (∑ q : Cosets L M, f q) =
      L.G 6 + ∑ q ∈ (Finset.univ : Finset (Cosets L M)).erase 0, f q := by
    rw [← Finset.sum_erase_add _ _ (Finset.mem_univ (0 : Cosets L M))]
    rw [show f 0 = L.G 6 from zero_coset_power_sum L M 6]
    exact add_comm _ _
  rw [PeriodPair.g₃, eisenstein_sum_over_cosets L M inclusion 6 (by decide)]
  change 140 * (∑ q : Cosets L M, f q) = _
  rw [split, mul_add, Finset.mul_sum]
  congr 1
  apply Finset.sum_congr rfl
  intro q member
  have regular := nonzero_coset_regular L M q (Finset.mem_erase.mp member).1
  rw [show f q = L.weierstrassP (-(q.out : ℂ)) ^ 3 -
      3 * L.g₂ * L.weierstrassP (-(q.out : ℂ)) / 20 - L.g₃ / 10 from
    normalized_inverse_sixth_power z _ regular]
  ring

end Cryptopals.SEAComplexLatticeDistribution59
