import SEAEtaAnalyticHostSeries

/-! Assemble the complete ordinary-plus-exceptional analytic power sum
from the exact source-selected q-series. This remains a local cusp identity;
global modular descent and fiber classification are separate. -/
namespace Cryptopals.SEAEtaAnalyticPowerSum

open Cryptopals.SEAEtaAnalyticExpansion
open Cryptopals.SEAEtaAnalyticEvaluation
open Cryptopals.SEAEtaPowerStreams Cryptopals.SEAEtaHostRow

noncomputable def ordinarySum (z : ℂ) (ell i : ℕ) : ℂ :=
  ∑ r ∈ Finset.range ell,
    (Cryptopals.SEAEtaFricke.analyticEtaQuotient ((z + r) / ell)
      ell (Cryptopals.SEAEtaParameters.sourceS ell))^i

noncomputable def exceptionalValue (z : ℂ) (ell i : ℕ) : ℂ :=
  (Cryptopals.SEAEtaFricke.analyticEtaQuotient
    (-1 / ((ell : ℂ) * z)) ell
    (Cryptopals.SEAEtaParameters.sourceS ell))^i

noncomputable def hostOrdinarySeries (z : ℂ) (ell i : ℕ) : ℂ :=
  seriesValue (fun n => (ell : ℂ) * PowerSeries.coeff
    (Cryptopals.SEAEtaPhase.sourceIndex ell
      (Cryptopals.SEAEtaParameters.sourceV ell) i n)
    (((Cryptopals.SEAEtaFormalUnit.formalQuotient (R := ℂ) ell) ^
      (2 * Cryptopals.SEAEtaParameters.sourceS ell))^i)) (q z)

noncomputable def hostExceptionalSeries (z : ℂ) (ell i : ℕ) : ℂ :=
  Cryptopals.SEAEtaExceptionalScale.sourceScale (F := ℂ) ell
    (Cryptopals.SEAEtaParameters.sourceS ell) i *
    seriesValue (powerStream
      (Cryptopals.SEAEtaPhase.inverseUnitCoefficient
        (exactUnit (F := ℂ) ell
          (Cryptopals.SEAEtaParameters.sourceS ell))) i) (q z)

theorem q_nonzero (z : ℂ) : q z ≠ 0 := by
  simp [q, Function.Periodic.qParam, Complex.exp_ne_zero]

theorem cusp_bound_descends (z : ℂ) (ell : ℕ) (positive : 0 < ell)
    (nearCusp : 2 * ‖q (z / ell)‖ < 1) :
    2 * ‖q z‖ < 1 := by
  let t := q (z / ell)
  have small : ‖t‖ < 1 := by linarith [norm_nonneg t]
  have power := Cryptopals.SEAEtaAnalyticConjugates.local_q_power z ell positive
  have qnorm : ‖q z‖ = ‖t‖^ell := by
    rw [← power, norm_pow]
  obtain ⟨k, hk⟩ := Nat.exists_eq_succ_of_ne_zero (Nat.ne_of_gt positive)
  rw [hk] at qnorm
  have upper : ‖t‖^k ≤ 1 := pow_le_one₀ (norm_nonneg t) small.le
  have bound : ‖q z‖ ≤ ‖t‖ := by
    calc
      ‖q z‖ = ‖t‖^k * ‖t‖ := by rw [qnorm, pow_succ]
      _ ≤ 1 * ‖t‖ := mul_le_mul_of_nonneg_right upper (norm_nonneg t)
      _ = ‖t‖ := one_mul _
  linarith

/-- The ordinary analytic power sum is the source-selected q-series
divided by exactly the host's integer pole `q^(i*v/ell)`. -/
theorem ordinary_sum_eq_host_laurent_local (z : ℂ) (ell i : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp : 2 * ‖q (z / ell)‖ < 1) :
    ordinarySum z ell i =
      hostOrdinarySeries z ell i /
        (q z)^(i * Cryptopals.SEAEtaParameters.sourceV ell / ell) := by
  let v := Cryptopals.SEAEtaParameters.sourceV ell
  let t := q (z / ell)
  let weight := i*v
  let shift := weight / ell
  let residue := weight % ell
  have source :=
    Cryptopals.SEAEtaAnalyticHostSeries.ordinary_analytic_power_sum_host_series_local
      z ell i positive upper nearCusp
  change ordinarySum z ell i * t^weight =
    t^residue * hostOrdinarySeries z ell i at source
  have tNonzero : t ≠ 0 := q_nonzero (z / ell)
  have qPower : t^ell = q z :=
    Cryptopals.SEAEtaAnalyticConjugates.local_q_power z ell positive
  have decomposition : t^weight = t^residue * (q z)^shift := by
    calc
      t^weight = t^(residue + ell*shift) := by
        rw [Nat.mod_add_div weight ell]
      _ = t^residue * (t^ell)^shift := by rw [pow_add, pow_mul]
      _ = t^residue * (q z)^shift := by rw [qPower]
  rw [decomposition] at source
  have cancelled : ordinarySum z ell i * (q z)^shift =
      hostOrdinarySeries z ell i := by
    apply mul_left_cancel₀ (pow_ne_zero _ tNonzero)
    calc
      t^residue * (ordinarySum z ell i * (q z)^shift) =
          ordinarySum z ell i * (t^residue * (q z)^shift) := by ring
      _ = t^residue * hostOrdinarySeries z ell i := source
  exact (eq_div_iff (pow_ne_zero _ (q_nonzero z))).mpr cancelled

/-- The exceptional host reciprocal is the positive-shift Fricke term. -/
theorem exceptional_value_eq_host_local (z : ℂ) (ell i : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp : 2 * ‖q (z / ell)‖ < 1) :
    exceptionalValue z ell i =
      hostExceptionalSeries z ell i *
        (q z)^(i * Cryptopals.SEAEtaParameters.sourceV ell) := by
  exact (Cryptopals.SEAEtaAnalyticExceptional.exceptional_source_power_matches_eta_local
    z ell i positive upper (cusp_bound_descends z ell positive nearCusp)).symm

/-- The full local analytic Newton power sum has precisely the source's
ordinary pole and exceptional positive-shift reciprocal streams. -/
theorem complete_analytic_power_sum_host_local (z : ℂ) (ell i : ℕ)
    (positive : 0 < ell)
    (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet)
    (nearCusp : 2 * ‖q (z / ell)‖ < 1) :
    ordinarySum z ell i + exceptionalValue z ell i =
      hostOrdinarySeries z ell i /
        (q z)^(i * Cryptopals.SEAEtaParameters.sourceV ell / ell) +
      hostExceptionalSeries z ell i *
        (q z)^(i * Cryptopals.SEAEtaParameters.sourceV ell) := by
  rw [ordinary_sum_eq_host_laurent_local z ell i positive upper nearCusp,
    exceptional_value_eq_host_local z ell i positive upper nearCusp]

end Cryptopals.SEAEtaAnalyticPowerSum
