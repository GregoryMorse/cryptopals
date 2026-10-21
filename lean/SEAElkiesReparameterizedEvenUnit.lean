import SEAElkiesFiniteParameterParity
import SEAElkiesEvenParameter

set_option autoImplicit false

/-! Compress an actual even invariant-parameter power series to the host's
`t=z²` indexing without changing any coefficient. -/
namespace Cryptopals.SEAElkiesReparameterizedEvenUnit

open SEAElkiesFiniteParameterParity SEAElkiesEvenParameter
open SEAElkiesFiniteInvariantParameter SEAElkiesRawFormalEquation

noncomputable def evenCompression
    {F : Type*} [Field F] (V : PowerSeries F) : PowerSeries F :=
  PowerSeries.mk fun n => PowerSeries.coeff (2 * n) V

theorem even_compression_reconstruction
    {F : Type*} [Field F] (V : PowerSeries F)
    (h2 : (2 : F) ≠ 0)
    (even : PowerSeries.rescale (-1 : F) V = V) :
    evenSubstitution (evenCompression V) = V := by
  ext n
  rw [even_substitution_coefficient]
  by_cases he : n % 2 = 0
  · simp only [he, ite_true, evenCompression, PowerSeries.coeff_mk]
    rw [show 2 * (n / 2) = n by omega]
  · have odd : Odd n := by
      refine ⟨n / 2, ?_⟩
      omega
    have hc := congrArg (PowerSeries.coeff n) even
    rw [PowerSeries.coeff_rescale, odd.neg_one_pow] at hc
    have hz : PowerSeries.coeff n V = 0 := by
      have hmul : (2 : F) * PowerSeries.coeff n V = 0 := by
        rw [show (2 : F) * PowerSeries.coeff n V =
            PowerSeries.coeff n V - (-1 : F) * PowerSeries.coeff n V by ring]
        rw [hc, sub_self]
      exact (mul_eq_zero.mp hmul).resolve_left h2
    simp [he, hz]

theorem actual_reparameterized_unit_is_even_substitution
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (h2 : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    let Q := inverseFiniteParameter a b limit positive
    let V := PowerSeries.subst Q (shortFormalCurve a b).formalU
    evenSubstitution (evenCompression V) = V := by
  dsimp only
  exact even_compression_reconstruction _ h2
    (reparameterized_raw_unit_even a b limit h2 positive)

end Cryptopals.SEAElkiesReparameterizedEvenUnit
