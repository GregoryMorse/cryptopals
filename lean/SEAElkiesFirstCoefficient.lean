import SEAElkiesKernelSeriesExtraction

set_option autoImplicit false

/-! The first normalized Laurent coefficient of the genuine cyclic
kernel, independent of the later weighted differential equation. -/
namespace Cryptopals.SEAElkiesFirstCoefficient

open SEAElkiesKernelSeriesExtraction
open SEAEtaJTriangular

theorem wp_power_first_zero
    {F : Type*} [Field F] (sourceCoefficients : ℕ → F) (d : ℕ) :
    SEAEtaPowerStreams.powerStream (wpUnit sourceCoefficients) d 1 = 0 := by
  rw [SEAEtaPowerStreams.power_stream_coefficient,
    PowerSeries.coeff_one_pow]
  simp [SEAEtaFormalLaurent.formalPower, wpUnit]

theorem normalized_kernel_first
    {F : Type*} [Field F]
    (sourceCoefficients coefficients : ℕ → F) (d : ℕ) (positive : 0 < d) :
    PowerSeries.coeff 1
        (normalizedKernelSeries (wpUnit sourceCoefficients) coefficients d) =
      coefficients 1 := by
  rw [normalized_kernel_series_coefficient
    (wpUnit sourceCoefficients) coefficients d 1 (by omega)]
  simp [normalizedPolynomialCell, Finset.sum_range_succ,
    wp_power_first_zero sourceCoefficients,
    power_stream_constant_one (wpUnit sourceCoefficients)
      (wp_unit_constant sourceCoefficients)]

end Cryptopals.SEAElkiesFirstCoefficient
