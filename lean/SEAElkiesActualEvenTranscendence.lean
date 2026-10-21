import SEAElkiesActualSourceTranscendence
import SEAElkiesEvenLaurent

set_option autoImplicit false

/-! Transfer the actual normalized source abscissa from the host's `t`
Laurent field to the geometric `z` Laurent field under `t ↦ z²`. -/
namespace Cryptopals.SEAElkiesActualEvenTranscendence

open SEAElkiesActualWpUnit SEAElkiesActualSourceTranscendence
open SEAElkiesEvenLaurent

theorem actual_source_even_laurent_x_transcendental
    (p d : ℕ) [Fact (Nat.Prime p)] (a b : ZMod p) :
    Transcendental (ZMod p)
      ((HahnSeries.single (-2) 1 : LaurentSeries (ZMod p)) *
        evenLaurent (ZMod p)
          (actualWpUnit a b (2 * d + 1) (by omega) :
            LaurentSeries (ZMod p))) := by
  have h := evenLaurent_transcendental
    ((HahnSeries.single (-1) 1 : LaurentSeries (ZMod p)) *
      (actualWpUnit a b (2 * d + 1) (by omega) :
        LaurentSeries (ZMod p)))
    (actual_source_x_transcendental p d a b)
  simpa only [map_mul, evenLaurent_single, mul_neg, mul_one] using h

end Cryptopals.SEAElkiesActualEvenTranscendence
