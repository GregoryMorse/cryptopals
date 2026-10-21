import SEAElkiesActualKernelUnit
import SEAElkiesEvenLaurentSeries
import SEAElkiesLaurentTranscendence

set_option autoImplicit false

/-! The invariant source abscissa has a genuine pole over any field of
characteristic different from two, not just over `ZMod p`. This is the
injectivity input for lifting a geometric extension-field cyclic quotient
to its Laurent completion. -/
namespace Cryptopals.SEAVeluGenericZTranscendence

open SEAElkiesActualWpUnit SEAElkiesActualKernelUnit
open SEAElkiesLaurentTranscendence SEAElkiesEvenLaurent
open SEAElkiesEvenLaurentSeries SEAElkiesInvariantXUnit
open SEAElkiesKernelSeriesExtraction SEAElkiesWpHostBridge

theorem generic_source_t_x_transcendental
    {F : Type*} [Field F] (a b : F) (limit : Nat)
    (positive : 1 ≤ limit) :
    Transcendental F
      ((HahnSeries.single (-1) 1 : LaurentSeries F) *
        (actualWpUnit a b limit positive : LaurentSeries F)) := by
  have h := normalized_laurent_coordinate_transcendental
    (wpUnit (actualSourceCoefficients a b limit positive))
    (wp_unit_constant _)
  rw [actual_wp_series_is_host_layout a b limit positive] at h
  exact h

theorem generic_source_even_z_x_transcendental
    {F : Type*} [Field F] (a b : F) (limit : Nat)
    (positive : 1 ≤ limit) :
    Transcendental F
      ((HahnSeries.single (-2) 1 : LaurentSeries F) *
        evenLaurent F
          (actualWpUnit a b limit positive : LaurentSeries F)) := by
  have h := evenLaurent_transcendental
    ((HahnSeries.single (-1) 1 : LaurentSeries F) *
      (actualWpUnit a b limit positive : LaurentSeries F))
    (generic_source_t_x_transcendental a b limit positive)
  simpa only [map_mul, evenLaurent_single, mul_neg, mul_one] using h

theorem generic_source_z_x_eq_even_laurent
    {F : Type*} [Field F] (a b : F) (limit : Nat)
    (twoNonzero : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    (HahnSeries.single (-2) 1 : LaurentSeries F) *
        (invariantXUnit a b limit positive : LaurentSeries F) =
      evenLaurent F
        ((HahnSeries.single (-1) 1 : LaurentSeries F) *
          (actualWpUnit a b limit positive : LaurentSeries F)) := by
  have hseries := evenLaurent_coe_powerSeries
    (actualWpUnit a b limit positive)
  rw [actual_wp_unit_lift a b limit twoNonzero positive] at hseries
  rw [map_mul, evenLaurent_single]
  simpa only [mul_neg, mul_one] using congrArg
    (fun q : LaurentSeries F => HahnSeries.single (-2) 1 * q)
      hseries.symm

theorem generic_source_z_x_transcendental
    {F : Type*} [Field F] (a b : F) (limit : Nat)
    (twoNonzero : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    Transcendental F
      ((HahnSeries.single (-2) 1 : LaurentSeries F) *
        (invariantXUnit a b limit positive : LaurentSeries F)) := by
  have h := generic_source_even_z_x_transcendental a b limit positive
  rw [generic_source_z_x_eq_even_laurent a b limit twoNonzero positive]
  simpa only [map_mul, evenLaurent_single, mul_neg, mul_one] using h

end Cryptopals.SEAVeluGenericZTranscendence
