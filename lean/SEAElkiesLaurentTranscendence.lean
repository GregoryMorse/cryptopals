import SEAElkiesKernelSeriesExtraction
import Mathlib.RingTheory.Algebraic.Defs

set_option autoImplicit false

/-! A Laurent coordinate with a simple pole and normalized leading unit
is transcendental over its coefficient field. Pole clearing makes the
highest polynomial coefficient visible as the constant power-series cell. -/
namespace Cryptopals.SEAElkiesLaurentTranscendence

open SEAElkiesKernelSeriesExtraction SEAEtaJTriangular

theorem normalized_polynomial_constant
    {F : Type*} [Field F] (P : Polynomial F) (unit : ℕ → F)
    (unitZero : unit 0 = 1) :
    PowerSeries.constantCoeff
      (normalizedKernelSeries unit
        (fun k => P.coeff (P.natDegree - k)) P.natDegree) =
      P.leadingCoeff := by
  rw [← PowerSeries.coeff_zero_eq_constantCoeff_apply]
  rw [normalized_kernel_series_coefficient unit
    (fun k => P.coeff (P.natDegree - k)) P.natDegree 0 (by omega)]
  simp [normalizedPolynomialCell, power_stream_constant_one unit unitZero,
    Polynomial.coeff_natDegree]

theorem normalized_laurent_coordinate_transcendental
    {F : Type*} [Field F] (unit : ℕ → F) (unitZero : unit 0 = 1) :
    Transcendental F
      ((HahnSeries.single (-1) 1 : LaurentSeries F) *
        (SEAEtaFormalLaurent.formalPower unit : LaurentSeries F)) := by
  apply transcendental_iff.mpr
  intro P hEval
  by_contra hP
  have hidentity := normalized_kernel_laurent_polynomial
    P P.natDegree le_rfl unit
  dsimp only at hidentity
  rw [hEval, mul_zero] at hidentity
  have hconstant := normalized_polynomial_constant P unit unitZero
  have hCoeff := congrArg (fun q : LaurentSeries F => q.coeff 0) hidentity
  simp only [HahnSeries.coeff_zero, PowerSeries.coeff_coe] at hCoeff
  have hnonzero : P.leadingCoeff ≠ 0 :=
    Polynomial.leadingCoeff_ne_zero.mpr hP
  exact hnonzero (by simpa [← PowerSeries.coeff_zero_eq_constantCoeff_apply,
    hconstant] using hCoeff.symm)

end Cryptopals.SEAElkiesLaurentTranscendence
