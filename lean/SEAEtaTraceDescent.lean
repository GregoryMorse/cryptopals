import SEAEtaSourceModularity
import SEAEtaAnalyticPowerSum
import Mathlib.NumberTheory.ModularForms.NormTrace
import Mathlib.Tactic

/-! The source eta quotient is a weight-zero slash-invariant form at
`Γ₀(ell)`. The finite-index trace therefore descends it to level one.
Identifying this abstract trace with the source's explicit Newton conjugates
is a separate coset-representative theorem. -/
namespace Cryptopals.SEAEtaTraceDescent

open scoped MatrixGroups ModularForm

noncomputable def sourceForm (ell : ℕ) [NeZero ell] :
    SlashInvariantForm
      (CongruenceSubgroup.Gamma0 ell : Subgroup (GL (Fin 2) ℝ)) 0 where
  toFun := SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell)
  slash_action_eq' g hg := by
    obtain ⟨A, hA, rfl⟩ := hg
    ext z
    change ((SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell) :
      UpperHalfPlane → ℂ) ∣[(0 : ℤ)] A) z =
        SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell) z
    rw [ModularForm.SL_slash_def]
    simp only [neg_zero, zpow_zero, mul_one]
    exact SEAEtaSourceModularity.source_quotient_gamma0 ell
      (Nat.pos_of_ne_zero (NeZero.ne ell)) A hA z

noncomputable def sourceTrace (ell : ℕ) [NeZero ell] :
    SlashInvariantForm 𝒮ℒ 0 :=
  SlashInvariantForm.trace 𝒮ℒ (sourceForm ell)

theorem source_trace_level_one (ell : ℕ) [NeZero ell]
    (A : SL(2, ℤ)) (z : UpperHalfPlane) :
    sourceTrace ell (A • z) = sourceTrace ell z := by
  have hA : (A : GL (Fin 2) ℝ) ∈ 𝒮ℒ := by
    exact ⟨A, rfl⟩
  have invariant := (sourceTrace ell).slash_action_eq' (A : GL (Fin 2) ℝ) hA
  have atZ := congrFun invariant z
  change ((sourceTrace ell : UpperHalfPlane → ℂ) ∣[(0 : ℤ)] A) z =
    sourceTrace ell z at atZ
  rw [ModularForm.SL_slash_def] at atZ
  simpa using atZ

/-- The Fricke transform of every Newton power is still Γ₀-invariant:
Fricke inversion makes it `ell^(s*i) / f(z)^i`, where `f` is the source
quotient. This is the exceptional term of the explicit source sum. -/
noncomputable def frickePowerForm (ell i : ℕ) [NeZero ell] :
    SlashInvariantForm
      (CongruenceSubgroup.Gamma0 ell : Subgroup (GL (Fin 2) ℝ)) 0 where
  toFun z := ((ell : ℂ)^SEAEtaParameters.sourceS ell /
    SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell) z)^i
  slash_action_eq' g hg := by
    obtain ⟨A, hA, rfl⟩ := hg
    ext z
    change ((fun w : UpperHalfPlane =>
      ((ell : ℂ)^SEAEtaParameters.sourceS ell /
        SEAEtaHolomorphic.quotientOnH ell (SEAEtaParameters.sourceS ell) w)^i)
        ∣[(0 : ℤ)] A) z = _
    rw [ModularForm.SL_slash_def]
    simp only [neg_zero, zpow_zero, mul_one]
    rw [SEAEtaSourceModularity.source_quotient_gamma0 ell
      (Nat.pos_of_ne_zero (NeZero.ne ell)) A hA z]

theorem fricke_power_eq_exceptional (ell i : ℕ) [NeZero ell]
    (z : UpperHalfPlane) :
    frickePowerForm ell i z =
      SEAEtaAnalyticPowerSum.exceptionalValue (z : ℂ) ell i := by
  change ((ell : ℂ)^SEAEtaParameters.sourceS ell /
    SEAEtaFricke.analyticEtaQuotient (z : ℂ) ell
      (SEAEtaParameters.sourceS ell))^i = _
  unfold SEAEtaAnalyticPowerSum.exceptionalValue
  rw [SEAEtaFricke.analytic_eta_quotient_fricke (z : ℂ) ell
    (SEAEtaParameters.sourceS ell)
    (Nat.pos_of_ne_zero (NeZero.ne ell)) z.2]

noncomputable def frickeTrace (ell i : ℕ) [NeZero ell] :
    SlashInvariantForm 𝒮ℒ 0 :=
  SlashInvariantForm.trace 𝒮ℒ (frickePowerForm ell i)

theorem fricke_trace_level_one (ell i : ℕ) [NeZero ell]
    (A : SL(2, ℤ)) (z : UpperHalfPlane) :
    frickeTrace ell i (A • z) = frickeTrace ell i z := by
  have hA : (A : GL (Fin 2) ℝ) ∈ 𝒮ℒ := ⟨A, rfl⟩
  have invariant := (frickeTrace ell i).slash_action_eq' (A : GL (Fin 2) ℝ) hA
  have atZ := congrFun invariant z
  change ((frickeTrace ell i : UpperHalfPlane → ℂ) ∣[(0 : ℤ)] A) z =
    frickeTrace ell i z at atZ
  rw [ModularForm.SL_slash_def] at atZ
  simpa using atZ

/-- Fricke followed by `S T^r` is exactly the ordinary source translate
`z ↦ (z+r)/ell`. This identifies every proposed ordinary coset term with
the corresponding analytic term before the coset enumeration is proved. -/
theorem fricke_power_on_ST (ell i r : ℕ) [NeZero ell]
    (z : UpperHalfPlane) :
    frickePowerForm ell i
        ((ModularGroup.S * ModularGroup.T ^ (r : ℤ)) • z) =
      (SEAEtaFricke.analyticEtaQuotient
        (((z : ℂ) + r) / ell) ell
        (SEAEtaParameters.sourceS ell))^i := by
  rw [fricke_power_eq_exceptional]
  unfold SEAEtaAnalyticPowerSum.exceptionalValue
  have action :
      (↑((ModularGroup.S * ModularGroup.T ^ (r : ℤ)) • z) : ℂ) =
        -1 / ((z : ℂ) + r) := by
    rw [mul_smul, UpperHalfPlane.modular_S_smul]
    rw [UpperHalfPlane.coe_mk]
    rw [inv_neg]
    change -((↑(ModularGroup.T ^ (r : ℤ) • z) : ℂ))⁻¹ = _
    rw [ModularGroup.coe_T_zpow_smul_eq]
    simp [div_eq_mul_inv]
  rw [action]
  have nonzero : (z : ℂ) + r ≠ 0 := by
    intro zero
    have imag : 0 < (((z : ℂ) + r).im) := by
      simpa using z.im_pos
    simp [zero] at imag
  have ellNonzero : (ell : ℂ) ≠ 0 := by
    exact_mod_cast NeZero.ne ell
  congr 1
  field_simp [nonzero, ellNonzero]

noncomputable def proposedCosetSum (ell i : ℕ) [NeZero ell]
    (z : UpperHalfPlane) : ℂ :=
  frickePowerForm ell i z +
    ∑ r ∈ Finset.range ell,
      frickePowerForm ell i
        ((ModularGroup.S * ModularGroup.T ^ (r : ℤ)) • z)

/-- The proposed identity and `S T^r` cosets give exactly the complete
ordinary-plus-Fricke expression generated by the host. The separate
coset-enumeration theorem will identify this finite sum with `frickeTrace`. -/
theorem proposed_coset_sum_eq_analytic (ell i : ℕ) [NeZero ell]
    (z : UpperHalfPlane) :
    proposedCosetSum ell i z =
      SEAEtaAnalyticPowerSum.ordinarySum (z : ℂ) ell i +
        SEAEtaAnalyticPowerSum.exceptionalValue (z : ℂ) ell i := by
  unfold proposedCosetSum SEAEtaAnalyticPowerSum.ordinarySum
  rw [fricke_power_eq_exceptional]
  have ordinary :
      (∑ r ∈ Finset.range ell,
        frickePowerForm ell i
          ((ModularGroup.S * ModularGroup.T ^ (r : ℤ)) • z)) =
      ∑ r ∈ Finset.range ell,
        (SEAEtaFricke.analyticEtaQuotient
          (((z : ℂ) + r) / ell) ell
          (SEAEtaParameters.sourceS ell))^i := by
    apply Finset.sum_congr rfl
    intro r _
    exact fricke_power_on_ST ell i r z
  rw [ordinary]
  ring

end Cryptopals.SEAEtaTraceDescent
