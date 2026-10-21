import SEAEtaConjugates

/-! Repeated low-first multiplication for the eta generator's ordinary and
reciprocal power streams. These are coefficient-level models of the Python
and C# fixed-precision loops, not a claim of analytic eta modularity. -/

namespace Cryptopals.SEAEtaPowerStreams

open Cryptopals.SEAEtaPhase Cryptopals.SEAEtaFormalLaurent
open Cryptopals.SEAEtaConjugates

variable {R : Type*} [CommSemiring R]

def oneStream : Nat → R := fun n => if n = 0 then 1 else 0

def powerStream (base : Nat → R) : Nat → Nat → R
  | 0 => oneStream
  | i+1 => fun n => convolutionCoefficient (powerStream base i) base n

/-- The untruncated recurrence is the coefficient stream of the actual
formal-power-series power. -/
theorem power_stream_formal (base : Nat → R) (i : Nat) :
    formalPower (powerStream base i) = (formalPower base)^i := by
  induction i with
  | zero =>
      ext n
      simp [formalPower, powerStream, oneStream]
  | succ i ih =>
      ext n
      rw [pow_succ, ← ih, power_product_coefficient]
      simp [formalPower, powerStream]

theorem power_stream_coefficient (base : Nat → R) (i n : Nat) :
    (powerStream base i) n =
      PowerSeries.coeff n ((formalPower base)^i) := by
  rw [← power_stream_formal]
  simp [formalPower]

/-- Exactly `precision` low-first cells are kept after each multiply. -/
def finitePowerStream (base : Nat → R) (precision : Nat) : Nat → Nat → R
  | 0 => finitePrefix oneStream precision
  | i+1 => finitePrefix (fun n => convolutionCoefficient
      (finitePowerStream base precision i) (finitePrefix base precision) n) precision

theorem finite_power_stream_exact (base : Nat → R) (precision i : Nat) :
    finitePowerStream base precision i =
      finitePrefix (powerStream base i) precision := by
  induction i with
  | zero => rfl
  | succ i ih =>
      funext n
      change (if n < precision then convolutionCoefficient
          (finitePowerStream base precision i) (finitePrefix base precision) n else 0) =
        (if n < precision then convolutionCoefficient
          (powerStream base i) base n else 0)
      by_cases inside : n < precision
      · simp only [ite_eq_left inside]
        rw [ih]
        exact convolution_finite_prefix (powerStream base i) base precision n inside
      · simp [inside]

/-- The source-shaped finite power loops feed the complete formal-conjugate
row proved in `SEAEtaConjugates`. -/
theorem powered_host_row {F : Type*} [Field F]
    (zeta : Fˣ) (ell v i n precision : Nat)
    (primitive : IsPrimitiveRoot zeta ell) (positive : 0 < ell)
    (inside : n < precision) (unit reciprocal : Nat → F) (scale : F) :
    let exponent : Int := (n : Int)-((i*v/ell : Nat) : Int)
    (∑ r ∈ Finset.range ell,
      twistedConjugate zeta (i*v) r
        (finitePowerStream unit (ell*precision) i)).coeff
          ((ell : Int)*exponent) +
      (exceptionalConjugate (i*v) scale
        (finitePowerStream reciprocal precision i)).coeff exponent =
      (ell : F)*(powerStream unit i) (sourceIndex ell v i n) +
        if (i*v : Int) ≤ exponent then
          scale*(powerStream reciprocal i)
            (exponent-(i*v : Int)).toNat else 0 := by
  simpa only [finite_power_stream_exact] using
    full_power_sum_host_cell zeta ell v i n precision primitive positive inside
      (powerStream unit i) (powerStream reciprocal i) scale

/-- The manually defined inverse stream is an actual inverse in the formal
power-series ring, not merely a finite residual that happened to vanish. -/
theorem formal_inverse_product {F : Type*} [Field F]
    (unit : Nat → F) (constant : unit 0 = 1) :
    formalPower unit * formalPower (inverseUnitCoefficient unit) = 1 := by
  ext n
  rw [power_product_coefficient,
    inverse_unit_convolution_right unit constant n]
  cases n <;> simp

theorem formal_reciprocal_powers {F : Type*} [Field F]
    (unit : Nat → F) (constant : unit 0 = 1) (i : Nat) :
    (formalPower unit)^i *
      (formalPower (inverseUnitCoefficient unit))^i = 1 := by
  rw [← mul_pow, formal_inverse_product unit constant, one_pow]

/-- The complete host row in terms of powers of one formal unit series and
its manually constructed reciprocal. The analytic eta identification and
transformation scalar remain separate obligations. -/
theorem formal_unit_power_row {F : Type*} [Field F]
    (zeta : Fˣ) (ell v i n precision : Nat)
    (primitive : IsPrimitiveRoot zeta ell) (positive : 0 < ell)
    (inside : n < precision) (unit : Nat → F) (scale : F) :
    let exponent : Int := (n : Int)-((i*v/ell : Nat) : Int)
    (∑ r ∈ Finset.range ell,
      twistedConjugate zeta (i*v) r
        (finitePowerStream unit (ell*precision) i)).coeff
          ((ell : Int)*exponent) +
      (exceptionalConjugate (i*v) scale
        (finitePowerStream (inverseUnitCoefficient unit) precision i)).coeff
          exponent =
      (ell : F)*PowerSeries.coeff (sourceIndex ell v i n)
        ((formalPower unit)^i) +
        if (i*v : Int) ≤ exponent then
          scale*PowerSeries.coeff (exponent-(i*v : Int)).toNat
            ((formalPower (inverseUnitCoefficient unit))^i) else 0 := by
  simpa only [power_stream_coefficient] using
    powered_host_row zeta ell v i n precision primitive positive inside
      unit (inverseUnitCoefficient unit) scale

end Cryptopals.SEAEtaPowerStreams
