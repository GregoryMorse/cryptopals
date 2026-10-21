import SEAElkiesLowOrder
import SEAElkiesKernelSeriesExtraction

set_option autoImplicit false

/-! Identify the coefficient layout used by the SEA extraction host with the
genuine pole-cleared x-coordinate. The numerical Weierstrass recurrence for
the tail is a separate remaining refinement obligation. -/
namespace Cryptopals.SEAElkiesWpHostBridge

open SEAElkiesActualWpUnit SEAElkiesLowOrder
open SEAElkiesKernelSeriesExtraction

noncomputable def actualSourceCoefficients
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) : ℕ → F :=
  fun n => PowerSeries.coeff (n + 1) (actualWpUnit a b limit positive)

theorem host_wp_unit_exact
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit) (n : ℕ) :
    wpUnit (actualSourceCoefficients a b limit positive) n =
      PowerSeries.coeff n (actualWpUnit a b limit positive) := by
  cases n with
  | zero =>
      change (1 : F) = PowerSeries.coeff 0
        (actualWpUnit a b limit positive)
      simpa only [PowerSeries.coeff_zero_eq_constantCoeff_apply] using
        (actual_wp_unit_constant a b limit positive).symm
  | succ n =>
      cases n with
      | zero =>
          exact (actual_wp_unit_first_zero a b limit positive).symm
      | succ n =>
          rfl

end Cryptopals.SEAElkiesWpHostBridge
