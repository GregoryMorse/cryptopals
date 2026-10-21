import SEAElkiesLaurentTranscendence
import SEAElkiesActualKernelUnit

set_option autoImplicit false

/-! The actual source curve's invariant x-coordinate is transcendental
in the host's even Laurent parameter. Its original-parameter version is
the injectivity premise for TauCeti's function-field lift. -/
namespace Cryptopals.SEAElkiesActualSourceTranscendence

open SEAElkiesLaurentTranscendence SEAElkiesActualKernelUnit
open SEAElkiesActualWpUnit SEAElkiesWpHostBridge
open SEAElkiesKernelSeriesExtraction

theorem actual_source_x_transcendental
    (p d : ℕ) [Fact (Nat.Prime p)]
    (a b : ZMod p) :
    Transcendental (ZMod p)
      ((HahnSeries.single (-1) 1 : LaurentSeries (ZMod p)) *
        (actualWpUnit a b (2 * d + 1) (by omega) :
          LaurentSeries (ZMod p))) := by
  have h := normalized_laurent_coordinate_transcendental
    (wpUnit (actualSourceCoefficients a b (2 * d + 1) (by omega)))
    (wp_unit_constant _)
  rw [actual_wp_series_is_host_layout a b (2 * d + 1) (by omega)] at h
  exact h

end Cryptopals.SEAElkiesActualSourceTranscendence
