import SEAElkiesFiniteInvariantParameter
import Mathlib.RingTheory.PowerSeries.Order

set_option autoImplicit false

/-! The raw invariant density transports through the finite parameter's
formal inverse through precisely the retained SEA prefix. -/
namespace Cryptopals.SEAElkiesFiniteParameterTransport

open SEAElkiesFiniteInvariantParameter SEAElkiesRawInvariantDensity

theorem inverse_density_prefix
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (positive : 1 ≤ limit)
    (denominators : ∀ i < limit, ((i + 1 : ℕ) : F) ≠ 0)
    (n : ℕ) (within : n < limit) :
    let Q := inverseFiniteParameter a b limit positive
    PowerSeries.coeff n
      (PowerSeries.subst Q (rawDensity a b) * PowerSeries.derivative Q) =
        PowerSeries.coeff n (1 : PowerSeries F) := by
  dsimp only
  let P := finiteInvariantParameter a b limit
  let Q := inverseFiniteParameter a b limit positive
  let E := rawDensity a b
  have hq0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hq : PowerSeries.HasSubst Q :=
    PowerSeries.HasSubst.of_constantCoeff_zero' hq0
  have hprefix (i : ℕ) (hi : i < limit) :
      PowerSeries.coeff i (E - PowerSeries.derivative P) = 0 := by
    rw [map_sub]
    have hp := finite_parameter_derivative_prefix a b limit i
      (by omega) (denominators i hi)
    exact sub_eq_zero.mpr hp.symm
  have hord : (limit : ℕ∞) ≤ PowerSeries.order
      (E - PowerSeries.derivative P) :=
    PowerSeries.nat_le_order_iff.mpr hprefix
  have hsubst : (limit : ℕ∞) ≤ PowerSeries.order
      (PowerSeries.subst Q (E - PowerSeries.derivative P)) :=
    hord.trans (PowerSeries.le_order_subst_left' hq0)
  have hmul : PowerSeries.order
        (PowerSeries.subst Q (E - PowerSeries.derivative P)) ≤
      PowerSeries.order
        (PowerSeries.subst Q (E - PowerSeries.derivative P) *
          PowerSeries.derivative Q) := by
    calc
      _ ≤ PowerSeries.order
          (PowerSeries.subst Q (E - PowerSeries.derivative P)) +
            PowerSeries.order (PowerSeries.derivative Q) := by
              exact le_add_of_nonneg_right (by simp)
      _ ≤ _ := PowerSeries.le_order_mul _ _
  have hzero : PowerSeries.coeff n
      (PowerSeries.subst Q (E - PowerSeries.derivative P) *
        PowerSeries.derivative Q) = 0 :=
    (PowerSeries.nat_le_order_iff.mp (hsubst.trans hmul)) n within
  have hdiff :
      PowerSeries.subst Q E * PowerSeries.derivative Q -
          PowerSeries.subst Q (PowerSeries.derivative P) *
            PowerSeries.derivative Q =
        PowerSeries.subst Q (E - PowerSeries.derivative P) *
          PowerSeries.derivative Q := by
    rw [PowerSeries.subst_sub hq]
    ring
  have hd := congrArg (PowerSeries.coeff n) hdiff
  rw [map_sub, hzero] at hd
  have hchain := finite_parameter_inverse_chain a b limit positive
  change PowerSeries.subst Q (PowerSeries.derivative P) *
      PowerSeries.derivative Q = 1 at hchain
  rw [hchain] at hd
  exact sub_eq_zero.mp hd

/-- The accepted Elkies characteristic bound supplies every denominator
needed by the transported invariant differential prefix. -/
theorem inverse_zmod_density_prefix
    (p d : ℕ) [Fact (Nat.Prime p)] (bound : 2 * d + 1 < p)
    (a b : ZMod p) (n : ℕ) (within : n < 2 * d + 1) :
    let Q := inverseFiniteParameter a b (2 * d + 1) (by omega)
    PowerSeries.coeff n
      (PowerSeries.subst Q (rawDensity a b) * PowerSeries.derivative Q) =
        PowerSeries.coeff n (1 : PowerSeries (ZMod p)) := by
  apply inverse_density_prefix a b (2 * d + 1) (by omega) ?_ n within
  intro i hi hz
  have dvd : p ∣ i + 1 := (ZMod.natCast_eq_zero_iff (i + 1) p).mp hz
  have le : p ≤ i + 1 := Nat.le_of_dvd (by omega) dvd
  omega

end Cryptopals.SEAElkiesFiniteParameterTransport
