import SEAElkiesInvariantDerivative
import SEAElkiesFiniteParameterTransport
import Mathlib.Tactic

set_option autoImplicit false

/-! The actual normalized short-curve differential before applying the
finite invariant-density transport prefix. -/
namespace Cryptopals.SEAElkiesActualInvariantDifferential

open SEAElkiesInvariantDerivative SEAElkiesInvariantXUnit
open SEAElkiesFiniteInvariantParameter SEAElkiesInvariantCurveEquation
open SEAElkiesRawFormalEquation SEAElkiesRawInvariantDensity
open SEAElkiesFiniteParameterTransport

theorem actual_normalized_differential
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (h2 : (2 : F) ≠ 0) (positive : 1 ≤ limit) :
    let Q := inverseFiniteParameter a b limit positive
    let B := invariantXUnit a b limit positive
    let C := invariantYUnit a b limit positive
    let E := PowerSeries.subst Q (rawDensity a b)
    PowerSeries.X * PowerSeries.derivative B - PowerSeries.C (2 : F) * B =
      -(PowerSeries.C (2 : F) * C * E * PowerSeries.derivative Q) := by
  dsimp only
  let Q := inverseFiniteParameter a b limit positive
  let V := parameterUnit a b limit positive
  let U := (shortFormalCurve a b).formalU
  let W := PowerSeries.subst Q U
  let E := PowerSeries.subst Q (rawDensity a b)
  let Vi := V⁻¹
  let Wi := W⁻¹
  have hv0 : PowerSeries.constantCoeff V ≠ 0 := by
    rw [parameter_unit_constant a b limit positive]
    exact one_ne_zero
  have hq0 : PowerSeries.constantCoeff Q = 0 := by
    simp [Q, inverseFiniteParameter]
  have hw0 : PowerSeries.constantCoeff W ≠ 0 := by
    dsimp [W]
    rw [PowerSeries.constantCoeff_eq]
    rw [PowerSeries.constantCoeff_subst_of_constantCoeff_zero hq0]
    simp [U]
  have hvi : Vi * V = 1 := PowerSeries.inv_mul_cancel V hv0
  have hwi : W * Wi = 1 := PowerSeries.mul_inv_cancel W hw0
  have hE := substituted_density_identity a b limit h2 positive
  dsimp only at hE
  have hE' : (2 : PowerSeries F) * E =
      2 + Q * PowerSeries.subst Q (PowerSeries.derivative U) * Wi := by
    have multiplied := congrArg (fun s : PowerSeries F => s * Wi) hE
    simp only [map_ofNat] at multiplied
    calc
      (2 : PowerSeries F) * E =
          (2 * W * E) * Wi := by
            calc
              _ = 2 * E * 1 := by ring
              _ = 2 * E * (W * Wi) := by rw [hwi]
              _ = _ := by ring
      _ = (2 * W + Q * PowerSeries.subst Q (PowerSeries.derivative U)) * Wi :=
        multiplied
      _ = 2 + Q * PowerSeries.subst Q (PowerSeries.derivative U) * Wi := by
        calc
          _ = 2 * (W * Wi) +
              Q * PowerSeries.subst Q (PowerSeries.derivative U) * Wi := by ring
          _ = _ := by rw [hwi]; ring
  have hQ := inverse_parameter_eq_X_mul_unit a b limit positive
  have hQd := inverse_parameter_derivative a b limit positive
  dsimp only at hQd
  have hD := derivative_invariant_x_unit a b limit positive
  dsimp only at hD
  have hbshift : Vi ^ 2 * Wi = Vi ^ 3 * Wi * V := by
    symm
    calc
      Vi ^ 3 * Wi * V = Vi ^ 2 * Wi * (Vi * V) := by ring
      _ = Vi ^ 2 * Wi := by rw [hvi, mul_one]
    
  have htshift : Vi ^ 2 * Wi ^ 2 = Vi ^ 3 * Wi * V * Wi := by
    symm
    calc
      Vi ^ 3 * Wi * V * Wi = Vi ^ 2 * Wi ^ 2 * (Vi * V) := by ring
      _ = Vi ^ 2 * Wi ^ 2 := by rw [hvi, mul_one]
  change PowerSeries.X * PowerSeries.derivative (invariantXUnit a b limit positive) -
      PowerSeries.C (2 : F) * invariantXUnit a b limit positive =
    -(PowerSeries.C (2 : F) * invariantYUnit a b limit positive * E *
      PowerSeries.derivative Q)
  rw [hD]
  change PowerSeries.X *
      (-(PowerSeries.C (2 : F) * Vi ^ 3 * PowerSeries.derivative V * Wi) -
        Vi ^ 2 * Wi ^ 2 * PowerSeries.subst Q (PowerSeries.derivative U) *
          PowerSeries.derivative Q) -
      PowerSeries.C (2 : F) * (Vi ^ 2 * Wi) =
    -(PowerSeries.C (2 : F) * (Vi ^ 3 * Wi) * E *
      PowerSeries.derivative Q)
  simp only [map_ofNat]
  rw [hQd]
  have hQ' : Q = PowerSeries.X * V := hQ
  have hterm : 2 * (Vi ^ 3 * Wi) * E *
      (V + PowerSeries.X * PowerSeries.derivative V) =
      Vi ^ 3 * Wi *
        (2 + Q *
          PowerSeries.subst Q (PowerSeries.derivative U) * Wi) *
          (V + PowerSeries.X * PowerSeries.derivative V) := by
    calc
      _ = Vi ^ 3 * Wi * (2 * E) *
          (V + PowerSeries.X * PowerSeries.derivative V) := by ring
      _ = _ := by rw [hE']
  rw [hterm, hbshift, htshift]
  rw [hQ']
  ring

theorem actual_invariant_differential_prefix
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (h2 : (2 : F) ≠ 0) (positive : 1 ≤ limit)
    (denominators : ∀ i < limit, ((i + 1 : ℕ) : F) ≠ 0)
    (n : ℕ) (within : n < limit) :
    let B := invariantXUnit a b limit positive
    let C := invariantYUnit a b limit positive
    PowerSeries.coeff n
        (PowerSeries.X * PowerSeries.derivative B -
          PowerSeries.C (2 : F) * B) =
      PowerSeries.coeff n (-(PowerSeries.C (2 : F) * C)) := by
  dsimp only
  let Q := inverseFiniteParameter a b limit positive
  let B := invariantXUnit a b limit positive
  let C := invariantYUnit a b limit positive
  let E := PowerSeries.subst Q (rawDensity a b)
  let T := E * PowerSeries.derivative Q - 1
  have hprefix : ∀ i < limit, PowerSeries.coeff i T = 0 := by
    intro i hi
    have h := inverse_density_prefix a b limit positive denominators i hi
    dsimp only at h
    simpa [T, E, Q, map_sub] using sub_eq_zero.mpr h
  have hord : (limit : ℕ∞) ≤ PowerSeries.order T :=
    PowerSeries.nat_le_order_iff.mpr hprefix
  have hmul : (limit : ℕ∞) ≤
      PowerSeries.order (T * -(PowerSeries.C (2 : F) * C)) := by
    calc
      (limit : ℕ∞) ≤ PowerSeries.order T +
          PowerSeries.order (-(PowerSeries.C (2 : F) * C)) :=
        hord.trans (le_add_of_nonneg_right (by exact bot_le))
      _ ≤ PowerSeries.order (T * -(PowerSeries.C (2 : F) * C)) :=
        PowerSeries.le_order_mul _ _
  have hzero : PowerSeries.coeff n
      (T * -(PowerSeries.C (2 : F) * C)) = 0 :=
    (PowerSeries.nat_le_order_iff.mp hmul) n within
  have hd := actual_normalized_differential a b limit h2 positive
  dsimp only at hd
  have heq :
      (PowerSeries.X * PowerSeries.derivative B -
          PowerSeries.C (2 : F) * B) -
        (-(PowerSeries.C (2 : F) * C)) =
      T * -(PowerSeries.C (2 : F) * C) := by
    rw [show PowerSeries.X * PowerSeries.derivative B -
        PowerSeries.C (2 : F) * B =
          -(PowerSeries.C (2 : F) * C * E *
            PowerSeries.derivative Q) from hd]
    dsimp [T]
    ring
  have hc := congrArg (PowerSeries.coeff n) heq
  rw [map_sub, hzero] at hc
  exact sub_eq_zero.mp hc

theorem actual_invariant_zmod_differential_prefix
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) (n : ℕ) (within : n < 2 * d + 1) :
    let B := invariantXUnit a b (2 * d + 1) (by omega)
    let C := invariantYUnit a b (2 * d + 1) (by omega)
    PowerSeries.coeff n
        (PowerSeries.X * PowerSeries.derivative B -
          PowerSeries.C (2 : ZMod p) * B) =
      PowerSeries.coeff n (-(PowerSeries.C (2 : ZMod p) * C)) := by
  have h2 : (2 : ZMod p) ≠ 0 := by
    intro hz
    have dvd : p ∣ 2 := (ZMod.natCast_eq_zero_iff 2 p).mp hz
    have le : p ≤ 2 := Nat.le_of_dvd (by decide) dvd
    omega
  exact actual_invariant_differential_prefix a b (2 * d + 1)
    h2 (by omega) (by
      intro i hi hz
      have dvd : p ∣ i + 1 := (ZMod.natCast_eq_zero_iff (i + 1) p).mp hz
      have le : p ≤ i + 1 := Nat.le_of_dvd (by omega) dvd
      omega) n within

theorem actual_weierstrass_ode_prefix
    {F : Type*} [Field F] (a b : F) (limit : ℕ)
    (h2 : (2 : F) ≠ 0) (positive : 1 ≤ limit)
    (denominators : ∀ i < limit, ((i + 1 : ℕ) : F) ≠ 0)
    (n : ℕ) (within : n < limit) :
    let B := invariantXUnit a b limit positive
    PowerSeries.coeff n
      ((PowerSeries.X * PowerSeries.derivative B -
          PowerSeries.C (2 : F) * B) ^ 2) =
    PowerSeries.coeff n
      (PowerSeries.C (4 : F) *
        (B ^ 3 + PowerSeries.C a * PowerSeries.X ^ 4 * B +
          PowerSeries.C b * PowerSeries.X ^ 6)) := by
  dsimp only
  let B := invariantXUnit a b limit positive
  let C := invariantYUnit a b limit positive
  let A := PowerSeries.X * PowerSeries.derivative B -
    PowerSeries.C (2 : F) * B
  let D := -(PowerSeries.C (2 : F) * C)
  have hdiff : (limit : ℕ∞) ≤ PowerSeries.order (A - D) := by
    apply PowerSeries.nat_le_order_iff.mpr
    intro i hi
    rw [map_sub]
    exact sub_eq_zero.mpr
      (actual_invariant_differential_prefix a b limit h2 positive
        denominators i hi)
  have hproduct : (limit : ℕ∞) ≤ PowerSeries.order ((A - D) * (A + D)) := by
    calc
      (limit : ℕ∞) ≤ PowerSeries.order (A - D) +
          PowerSeries.order (A + D) :=
        hdiff.trans (le_add_of_nonneg_right (by exact bot_le))
      _ ≤ PowerSeries.order ((A - D) * (A + D)) :=
        PowerSeries.le_order_mul _ _
  have hzero : PowerSeries.coeff n ((A - D) * (A + D)) = 0 :=
    (PowerSeries.nat_le_order_iff.mp hproduct) n within
  have hcurve := actual_invariant_power_series_curve a b limit positive
  dsimp only at hcurve
  have heq : A ^ 2 - PowerSeries.C (4 : F) *
      (B ^ 3 + PowerSeries.C a * PowerSeries.X ^ 4 * B +
        PowerSeries.C b * PowerSeries.X ^ 6) =
      (A - D) * (A + D) := by
    rw [show B ^ 3 + PowerSeries.C a * PowerSeries.X ^ 4 * B +
        PowerSeries.C b * PowerSeries.X ^ 6 = C ^ 2 from hcurve.symm]
    simp only [D, map_ofNat]
    ring
  have hc := congrArg (PowerSeries.coeff n) heq
  rw [map_sub, hzero] at hc
  exact sub_eq_zero.mp hc

theorem actual_zmod_weierstrass_ode_prefix
    (p d : ℕ) [Fact (Nat.Prime p)]
    (degree : 0 < d) (bound : 2 * d + 1 < p)
    (a b : ZMod p) (n : ℕ) (within : n < 2 * d + 1) :
    let B := invariantXUnit a b (2 * d + 1) (by omega)
    PowerSeries.coeff n
      ((PowerSeries.X * PowerSeries.derivative B -
          PowerSeries.C (2 : ZMod p) * B) ^ 2) =
    PowerSeries.coeff n
      (PowerSeries.C (4 : ZMod p) *
        (B ^ 3 + PowerSeries.C a * PowerSeries.X ^ 4 * B +
          PowerSeries.C b * PowerSeries.X ^ 6)) := by
  have h2 : (2 : ZMod p) ≠ 0 := by
    intro hz
    have dvd : p ∣ 2 := (ZMod.natCast_eq_zero_iff 2 p).mp hz
    have le : p ≤ 2 := Nat.le_of_dvd (by decide) dvd
    omega
  exact actual_weierstrass_ode_prefix a b (2 * d + 1) h2 (by omega)
    (by
      intro i hi hz
      have dvd : p ∣ i + 1 := (ZMod.natCast_eq_zero_iff (i + 1) p).mp hz
      have le : p ≤ i + 1 := Nat.le_of_dvd (by omega) dvd
      omega) n within

end Cryptopals.SEAElkiesActualInvariantDifferential
