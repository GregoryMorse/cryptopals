import SEAElkiesWpHostBridge
import SEAElkiesLaurentKernel

set_option autoImplicit false

/-! Feed the proved manual source stream into the genuine cyclic-kernel
Laurent substitution. The target quotient remains a separate geometric
identification. -/
namespace Cryptopals.SEAElkiesActualKernelUnit

open SEAElkiesActualWpUnit SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction SEAElkiesLaurentKernel
open QuadraticTwistCount SEAElkiesCyclicKernel
open WeierstrassCurve.Affine

theorem actual_wp_series_is_host_layout
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) :
    SEAEtaFormalLaurent.formalPower
      (wpUnit (actualSourceCoefficients a b limit positive)) =
        actualWpUnit a b limit positive := by
  ext n
  simp only [SEAEtaFormalLaurent.formalPower, PowerSeries.coeff_mk]
  exact host_wp_unit_exact a b limit positive n

theorem actual_cyclic_kernel_laurent_source
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point) :
    let kernel := cyclicKernel Point.xCoord point d
    let U : LaurentSeries (ZMod p) :=
      (actualWpUnit a b (2 * d + 1) (by omega) : LaurentSeries (ZMod p))
    let t : LaurentSeries (ZMod p) := HahnSeries.single 1 1
    let inverse : LaurentSeries (ZMod p) := HahnSeries.single (-1) 1
    t ^ d * Polynomial.aeval (inverse * U) kernel =
      (normalizedKernelSeries
        (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
        (fun cell => kernel.coeff (d - cell)) d : LaurentSeries (ZMod p)) := by
  have h := actual_cyclic_kernel_laurent_substitution p d a b point
    (actualSourceCoefficients a b (2 * d + 1) (by omega))
  dsimp only at h ⊢
  rw [actual_wp_series_is_host_layout a b (2 * d + 1) (by omega)] at h
  exact h

end Cryptopals.SEAElkiesActualKernelUnit
