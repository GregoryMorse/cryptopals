import SEAEtaPrimeCosets
import SEAEtaPowerSumHolomorphic
import Mathlib.Tactic

/-! Transport the explicit prime-level integral cosets to the finite-index
quotient used by Mathlib's modular trace. -/
namespace Cryptopals.SEAEtaCosetTraceBridge

open scoped MatrixGroups ModularForm
open scoped Manifold


abbrev IntegralCosets (ell : ℕ) :=
  SL(2, ℤ) ⧸ CongruenceSubgroup.Gamma0 ell

abbrev RealCosets (ell : ℕ) :=
  𝒮ℒ ⧸
    (CongruenceSubgroup.Gamma0 ell : Subgroup (GL (Fin 2) ℝ)).subgroupOf 𝒮ℒ

def intoReal (A : SL(2, ℤ)) : 𝒮ℒ :=
  ⟨(A : GL (Fin 2) ℝ), ⟨A, rfl⟩⟩

def intoRealHom : SL(2, ℤ) →* 𝒮ℒ where
  toFun := intoReal
  map_one' := Subtype.ext (by simp [intoReal])
  map_mul' A B := Subtype.ext (by simp [intoReal])

theorem into_real_injective : Function.Injective intoRealHom := by
  intro A B same
  exact Matrix.SpecialLinearGroup.mapGL_injective (congrArg Subtype.val same)

theorem into_real_surjective : Function.Surjective intoRealHom := by
  rintro ⟨g, ⟨A, rfl⟩⟩
  exact ⟨A, rfl⟩

noncomputable def intoRealEquiv : SL(2, ℤ) ≃* 𝒮ℒ :=
  MulEquiv.ofBijective intoRealHom
    ⟨into_real_injective, into_real_surjective⟩

theorem into_real_gamma0_iff (ell : ℕ) (A : SL(2, ℤ)) :
    intoRealHom A ∈
      (CongruenceSubgroup.Gamma0 ell : Subgroup (GL (Fin 2) ℝ)).subgroupOf 𝒮ℒ ↔
    A ∈ CongruenceSubgroup.Gamma0 ell := by
  change (A : GL (Fin 2) ℝ) ∈
    (CongruenceSubgroup.Gamma0 ell : Subgroup (GL (Fin 2) ℝ)) ↔ _
  constructor
  · rintro ⟨B, hB, equal⟩
    have same : B = A := Matrix.SpecialLinearGroup.mapGL_injective equal
    exact same ▸ hB
  · intro hA
    exact ⟨A, hA, rfl⟩

def toRealCosets (ell : ℕ) : IntegralCosets ell → RealCosets ell :=
  Quotient.map' intoRealHom (by
    intro A B related
    apply QuotientGroup.leftRel_apply.mpr
    have member := QuotientGroup.leftRel_apply.mp related
    simpa only [map_inv, map_mul] using
      (into_real_gamma0_iff ell (A⁻¹ * B)).mpr member)

theorem to_real_cosets_mk (ell : ℕ) (A : SL(2, ℤ)) :
    toRealCosets ell ⟦A⟧ = ⟦intoRealHom A⟧ := rfl

theorem to_real_cosets_surjective (ell : ℕ) :
    Function.Surjective (toRealCosets ell) := by
  intro q
  induction q using Quotient.inductionOn with
  | h g =>
    obtain ⟨A, rfl⟩ := into_real_surjective g
    exact ⟨⟦A⟧, rfl⟩

theorem to_real_cosets_injective (ell : ℕ) :
    Function.Injective (toRealCosets ell) := by
  intro q q' same
  induction q using Quotient.inductionOn with
  | h A =>
    induction q' using Quotient.inductionOn with
    | h B =>
      apply Quotient.sound
      apply QuotientGroup.leftRel_apply.mpr
      have related :
          (⟦intoRealHom A⟧ : RealCosets ell) = ⟦intoRealHom B⟧ := same
      have member := QuotientGroup.leftRel_apply.mp (Quotient.exact related)
      have mapped : intoRealHom (A⁻¹ * B) ∈
          (CongruenceSubgroup.Gamma0 ell : Subgroup (GL (Fin 2) ℝ)).subgroupOf 𝒮ℒ := by
        simpa only [map_inv, map_mul] using member
      exact (into_real_gamma0_iff ell (A⁻¹ * B)).mp mapped

noncomputable def cosetEquiv (ell : ℕ) : IntegralCosets ell ≃ RealCosets ell :=
  Equiv.ofBijective (toRealCosets ell)
    ⟨to_real_cosets_injective ell, to_real_cosets_surjective ell⟩

theorem trace_term_of_integral (ell i : ℕ) [NeZero ell]
    (A : SL(2, ℤ)) (z : UpperHalfPlane) :
    SlashInvariantForm.quotientFunc
      (SEAEtaTraceDescent.frickePowerForm ell i)
      (toRealCosets ell ⟦A⟧) z =
      SEAEtaTraceDescent.frickePowerForm ell i (A⁻¹ • z) := by
  rw [to_real_cosets_mk, SlashInvariantForm.quotientFunc_mk]
  have mappedInv : ((intoRealHom A).val)⁻¹ = ((A⁻¹) : GL (Fin 2) ℝ) := by
    simp [intoRealHom, intoReal]
  rw [mappedInv]
  have pointwise := congrFun
    (ModularForm.SL_slash_def (k := 0)
      (SEAEtaTraceDescent.frickePowerForm ell i : UpperHalfPlane → ℂ) A⁻¹) z
  simpa [ModularForm.SL_slash, neg_zero, zpow_zero] using pointwise

theorem fricke_trace_eq_proposed (ell i : ℕ) [NeZero ell]
    (prime : Nat.Prime ell)
    (z : UpperHalfPlane) :
    SEAEtaTraceDescent.frickeTrace ell i z =
      SEAEtaTraceDescent.proposedCosetSum ell i z := by
  let _ := Fintype.ofFinite (RealCosets ell)
  let e : Option (Fin ell) ≃ RealCosets ell :=
    (SEAEtaPrimeCosets.primeCosetEquiv ell prime).trans (cosetEquiv ell)
  rw [SEAEtaTraceDescent.frickeTrace, SlashInvariantForm.coe_trace, Finset.sum_apply]
  change (∑ q : RealCosets ell,
    SlashInvariantForm.quotientFunc
      (SEAEtaTraceDescent.frickePowerForm ell i) q z) = _
  rw [(Equiv.sum_comp e (fun q =>
    SlashInvariantForm.quotientFunc
      (SEAEtaTraceDescent.frickePowerForm ell i) q z)).symm]
  rw [Fintype.sum_option]
  unfold SEAEtaTraceDescent.proposedCosetSum
  have e_none : e none = toRealCosets ell ⟦(1 : SL(2, ℤ))⟧ := rfl
  have e_some (r : Fin ell) :
      e (some r) = toRealCosets ell ⟦SEAEtaPrimeCosets.ordinaryRep r⟧ := rfl
  rw [e_none, trace_term_of_integral, inv_one, one_smul]
  simp_rw [e_some, trace_term_of_integral]
  simp only [SEAEtaPrimeCosets.ordinaryRep, inv_inv]
  rw [Finset.sum_fin_eq_sum_range]
  congr 1
  apply Finset.sum_congr rfl
  intro r hr
  simp [Finset.mem_range.mp hr]

/-- The complete ordinary-plus-Fricke Newton power sum is invariant under
every integral modular transformation at prime level. -/
theorem analytic_power_sum_level_one (ell i : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) (A : SL(2, ℤ)) (z : UpperHalfPlane) :
    SEAEtaAnalyticPowerSum.ordinarySum ((A • z : UpperHalfPlane) : ℂ) ell i +
      SEAEtaAnalyticPowerSum.exceptionalValue ((A • z : UpperHalfPlane) : ℂ) ell i =
    SEAEtaAnalyticPowerSum.ordinarySum (z : ℂ) ell i +
      SEAEtaAnalyticPowerSum.exceptionalValue (z : ℂ) ell i := by
  rw [← SEAEtaTraceDescent.proposed_coset_sum_eq_analytic ell i (A • z),
    ← SEAEtaTraceDescent.proposed_coset_sum_eq_analytic ell i z,
    ← fricke_trace_eq_proposed ell i prime (A • z),
    ← fricke_trace_eq_proposed ell i prime z]
  exact SEAEtaTraceDescent.fricke_trace_level_one ell i A z

/-- The explicit finite-index trace is holomorphic throughout the upper
half-plane; only the separate cusp-growth condition remains for modular-form
membership. -/
theorem fricke_trace_holomorphic (ell i : ℕ) [NeZero ell]
    (prime : Nat.Prime ell) :
    MDiff (SEAEtaTraceDescent.frickeTrace ell i : UpperHalfPlane → ℂ) := by
  have analytic := SEAEtaPowerSumHolomorphic.complete_power_sum_holomorphic ell i
    (Nat.pos_of_ne_zero (NeZero.ne ell))
  have same : (SEAEtaTraceDescent.frickeTrace ell i : UpperHalfPlane → ℂ) =
      (fun z : UpperHalfPlane => SEAEtaAnalyticPowerSum.ordinarySum (z : ℂ) ell i +
        SEAEtaAnalyticPowerSum.exceptionalValue (z : ℂ) ell i) := by
    funext z
    exact (fricke_trace_eq_proposed ell i prime z).trans
      (SEAEtaTraceDescent.proposed_coset_sum_eq_analytic ell i z)
  rw [same]
  exact analytic

end Cryptopals.SEAEtaCosetTraceBridge
