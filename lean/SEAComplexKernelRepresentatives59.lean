import SEAComplexWeightTwoDistribution59
import SEAComplexIndexedDistribution59

set_option autoImplicit false
set_option maxHeartbeats 1000000

/-! The finite points used by the ordered distribution are a proved
complete set of cosets in the actual indexed quotient lattice. -/
namespace Cryptopals.SEAComplexKernelRepresentatives59

open Complex UpperHalfPlane SEAComplexPeriodPair SEAComplexLatticeCoordinates
open SEAComplexQuotientPeriods SEAComplexAllQuotientPeriods SEAComplexExceptionalPeriodEquality
open SEAComplexLatticeDistribution59 SEAComplexIndexedDistribution59

noncomputable def representative (z : UpperHalfPlane) (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (k : Fin ell) : ℂ :=
  match index with
  | none => (k.val : ℂ) / ell
  | some r => (k.val : ℂ) * ordinaryParameter z ell r

theorem representative_mem (z : UpperHalfPlane) (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (k : Fin ell) :
    representative z ell index k ∈ (quotientPeriodPair z ell index).lattice := by
  cases index with
  | none =>
    apply PeriodPair.mem_lattice.mpr
    refine ⟨(k.val : ℤ), 0, ?_⟩
    dsimp only [quotientPeriodPair, exceptionalPeriodPair, representative]
    push_cast
    ring
  | some r =>
    apply PeriodPair.mem_lattice.mpr
    refine ⟨0, (k.val : ℤ), ?_⟩
    dsimp only [quotientPeriodPair, basePeriodPair, representative]
    push_cast
    ring

theorem residue_eq_of_multiple (ell : Nat) [NeZero ell] (k j : Fin ell)
    (n : ℤ) (multiple : (k.val : ℤ) - j.val = (ell : ℤ) * n) : k = j := by
  have levelPositive : (0 : ℤ) < ell := by exact_mod_cast NeZero.pos ell
  have hk : (0 : ℤ) ≤ k.val ∧ (k.val : ℤ) < ell :=
    ⟨by positivity, by exact_mod_cast k.isLt⟩
  have hj : (0 : ℤ) ≤ j.val ∧ (j.val : ℤ) < ell :=
    ⟨by positivity, by exact_mod_cast j.isLt⟩
  have lower : -1 < n := by
    by_contra bad
    have hn : n ≤ -1 := by omega
    have bound := mul_le_mul_of_nonneg_left hn levelPositive.le
    nlinarith
  have upper : n < 1 := by
    by_contra bad
    have hn : 1 ≤ n := by omega
    have bound := mul_le_mul_of_nonneg_left hn levelPositive.le
    nlinarith
  have zero : n = 0 := by omega
  rw [zero, mul_zero] at multiple
  apply Fin.ext
  exact_mod_cast sub_eq_zero.mp multiple

theorem representative_difference_multiple (z : UpperHalfPlane) (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (k j : Fin ell)
    (belongs : representative z ell index k - representative z ell index j ∈
      (basePeriodPair z).lattice) :
    ∃ n : ℤ, (k.val : ℤ) - j.val = (ell : ℤ) * n := by
  obtain ⟨m, n, equation⟩ := PeriodPair.mem_lattice.mp belongs
  have levelNonzero : (ell : ℂ) ≠ 0 := by exact_mod_cast NeZero.ne ell
  have multiplied := congrArg (fun w : ℂ => (ell : ℂ) * w) equation
  cases index with
  | none =>
    have mapEqual : latticeMap z ((ell : ℝ) * m, (ell : ℝ) * n) =
        latticeMap z ((k.val : ℝ) - j.val, 0) := by
      dsimp only [basePeriodPair, representative] at multiplied
      field_simp [levelNonzero] at multiplied
      dsimp only [latticeMap, AddMonoidHom.coe_mk, ZeroHom.coe_mk]
      push_cast
      linear_combination multiplied
    have horizontal := congrArg Prod.fst (lattice_map_injective z mapEqual)
    change (ell : ℝ) * (m : ℝ) = (k.val : ℝ) - j.val at horizontal
    refine ⟨m, ?_⟩
    exact_mod_cast horizontal.symm
  | some r =>
    have mapEqual : latticeMap z ((ell : ℝ) * m, (ell : ℝ) * n) =
        latticeMap z (((k.val : ℝ) - j.val) * r.val, (k.val : ℝ) - j.val) := by
      dsimp only [basePeriodPair, representative, ordinaryParameter] at multiplied
      field_simp [levelNonzero] at multiplied
      dsimp only [latticeMap, AddMonoidHom.coe_mk, ZeroHom.coe_mk]
      push_cast
      linear_combination multiplied
    have vertical := congrArg Prod.snd (lattice_map_injective z mapEqual)
    change (ell : ℝ) * (n : ℝ) = (k.val : ℝ) - j.val at vertical
    refine ⟨n, ?_⟩
    exact_mod_cast vertical.symm

noncomputable def representativeCoset (z : UpperHalfPlane) (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) (k : Fin ell) :
    Cosets (basePeriodPair z) (quotientPeriodPair z ell index) :=
  QuotientAddGroup.mk' (sourceSubgroup (basePeriodPair z) (quotientPeriodPair z ell index))
    ⟨representative z ell index k, representative_mem z ell index k⟩

theorem representative_coset_injective (z : UpperHalfPlane) (ell : Nat) [NeZero ell]
    (index : Option (Fin ell)) : Function.Injective (representativeCoset z ell index) := by
  intro k j equal
  have difference := QuotientAddGroup.eq_iff_sub_mem.mp equal
  change representative z ell index k - representative z ell index j ∈
    (basePeriodPair z).lattice at difference
  obtain ⟨n, multiple⟩ := representative_difference_multiple z ell index k j difference
  exact residue_eq_of_multiple ell k j n multiple

noncomputable def representativeEquiv (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    Fin ell ≃ Cosets (basePeriodPair z) (quotientPeriodPair z ell index) := by
  let _ := indexedCosetsFintype z ell index
  apply Equiv.ofBijective (representativeCoset z ell index)
  apply (Fintype.bijective_iff_injective_and_card _).mpr
  refine ⟨representative_coset_injective z ell index, ?_⟩
  rw [Fintype.card_fin, ← Nat.card_eq_fintype_card, indexed_lattice_cosets_card]

theorem representative_equiv_zero (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) :
    representativeEquiv z ell index 0 = 0 := by
  change representativeCoset z ell index 0 = 0
  have liftedZero : (⟨representative z ell index 0, representative_mem z ell index 0⟩ :
      (quotientPeriodPair z ell index).lattice) = 0 := by
    apply Subtype.ext
    cases index <;> simp [representative]
  unfold representativeCoset
  rw [liftedZero, map_zero]

theorem representative_P_value (z : UpperHalfPlane) (ell : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (index : Option (Fin ell)) (k : Fin ell) :
    (basePeriodPair z).weierstrassP
      (-((representativeEquiv z ell index k).out : ℂ)) =
        (basePeriodPair z).weierstrassP (representative z ell index k) := by
  let q := representativeEquiv z ell index k
  have quotientEqual : QuotientAddGroup.mk' (sourceSubgroup (basePeriodPair z)
      (quotientPeriodPair z ell index)) q.out = representativeCoset z ell index k :=
    Quotient.out_eq' q
  have difference := QuotientAddGroup.eq_iff_sub_mem.mp quotientEqual
  change (q.out : ℂ) - representative z ell index k ∈ (basePeriodPair z).lattice at difference
  change (basePeriodPair z).weierstrassP (-(q.out : ℂ)) = _
  rw [PeriodPair.weierstrassP_neg]
  let rest : (basePeriodPair z).lattice := ⟨(q.out : ℂ) - representative z ell index k, difference⟩
  have argument : (q.out : ℂ) = representative z ell index k + (rest : ℂ) := by
    dsimp only [rest]
    ring
  rw [argument, PeriodPair.weierstrassP_add_coe]

end Cryptopals.SEAComplexKernelRepresentatives59
