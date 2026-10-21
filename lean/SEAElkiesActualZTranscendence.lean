import SEAElkiesActualEvenTranscendence
import SEAElkiesEvenLaurentSeries

set_option autoImplicit false

/-! The true invariant-parameter abscissa is transcendental in the
original `z` Laurent field. Unlike the even-parameter statement, this
field can also contain the curve's odd ordinate. -/
namespace Cryptopals.SEAElkiesActualZTranscendence

open SEAElkiesActualWpUnit SEAElkiesInvariantXUnit
open SEAElkiesActualEvenTranscendence SEAElkiesEvenLaurentSeries
open SEAElkiesEvenLaurent

theorem actual_source_z_x_eq_even_laurent
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) :
    (HahnSeries.single (-2) 1 : LaurentSeries (ZMod p)) *
        (invariantXUnit a b (2 * d + 1) (by omega) :
          LaurentSeries (ZMod p)) =
      evenLaurent (ZMod p)
        ((HahnSeries.single (-1) 1 : LaurentSeries (ZMod p)) *
          (actualWpUnit a b (2 * d + 1) (by omega) :
            LaurentSeries (ZMod p))) := by
  have htwo : (2 : ZMod p) ≠ 0 := by
    intro hz
    have dvd : p ∣ 2 := (ZMod.natCast_eq_zero_iff 2 p).mp hz
    have le : p ≤ 2 := Nat.le_of_dvd (by decide) dvd
    omega
  have hseries := evenLaurent_coe_powerSeries
    (actualWpUnit a b (2 * d + 1) (by omega))
  rw [actual_wp_unit_lift a b (2 * d + 1) htwo (by omega)] at hseries
  rw [map_mul, evenLaurent_single]
  simpa only [mul_neg, mul_one] using congrArg
    (fun q : LaurentSeries (ZMod p) => HahnSeries.single (-2) 1 * q) hseries.symm

theorem actual_source_z_x_transcendental
    (p d : ℕ) [Fact (Nat.Prime p)] (characteristic : 3 < p)
    (a b : ZMod p) :
    Transcendental (ZMod p)
      ((HahnSeries.single (-2) 1 : LaurentSeries (ZMod p)) *
        (invariantXUnit a b (2 * d + 1) (by omega) :
          LaurentSeries (ZMod p))) := by
  have hx := actual_source_even_laurent_x_transcendental p d a b
  rw [actual_source_z_x_eq_even_laurent p d characteristic a b]
  simpa only [map_mul, evenLaurent_single, mul_neg, mul_one] using hx

end Cryptopals.SEAElkiesActualZTranscendence
