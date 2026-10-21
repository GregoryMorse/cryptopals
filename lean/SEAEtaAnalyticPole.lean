import SEAEtaAnalyticExpansion

/-! Match the analytic eta quotient's fractional q prefactor with the
integer pole shift selected by the SEA source generator. -/

namespace Cryptopals.SEAEtaAnalyticPole

open Complex
open Cryptopals.SEAEtaAnalyticExpansion

/-- The source identity `s*ell=s+12*v` is precisely the equality between
the eta prefactor at `z` and the one at `ell*z`, after an integral `q^v`
shift. This version has no division or branch choices. -/
theorem source_q_pole_identity (z : ℂ) (ell : ℕ) (positive : 0 < ell) :
    (Function.Periodic.qParam 24 z) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell) *
      (q z) ^ Cryptopals.SEAEtaParameters.sourceV ell =
    (Function.Periodic.qParam 24 ((ell : ℂ) * z)) ^
        (2 * Cryptopals.SEAEtaParameters.sourceS ell) := by
  let s := Cryptopals.SEAEtaParameters.sourceS ell
  let v := Cryptopals.SEAEtaParameters.sourceV ell
  have h : (s : ℂ) * ell = s + 12 * v := by
    exact_mod_cast Cryptopals.SEAEtaTranslation.source_pole_additive ell positive
  have exponent :
      (2 * s : ℂ) * (2 * Real.pi * I * ((ell : ℂ) * z) / 24) =
        (2 * s : ℂ) * (2 * Real.pi * I * z / 24) +
          (v : ℂ) * (2 * Real.pi * I * z) := by
    linear_combination (Real.pi : ℂ) * I * z / 6 * h
  change (Function.Periodic.qParam 24 z) ^ (2*s) *
      (q z)^v = (Function.Periodic.qParam 24 ((ell : ℂ)*z))^(2*s)
  simp only [q, Function.Periodic.qParam]
  rw [← Complex.exp_nat_mul, ← Complex.exp_nat_mul,
    ← Complex.exp_nat_mul, ← Complex.exp_add]
  have cast24 : ((24 : ℝ) : ℂ) = 24 := by norm_num
  have cast1 : ((1 : ℝ) : ℂ) = 1 := by norm_num
  rw [cast24, cast1, div_one]
  simpa only [Nat.cast_mul, Nat.cast_ofNat] using
    (congrArg Complex.exp exponent.symm)

/-- The generator's formal expression `q^-v (E(q)/E(q^ell))^(2s)` agrees
with the analytic eta quotient after multiplying by its pole shift. -/
theorem analytic_quotient_pole (z : ℂ) (ell : ℕ)
    (positive : 0 < ell) (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet) :
    Cryptopals.SEAEtaFricke.analyticEtaQuotient z ell
        (Cryptopals.SEAEtaParameters.sourceS ell) *
      (q z) ^ Cryptopals.SEAEtaParameters.sourceV ell =
    (eulerFunction (q z) / eulerFunction ((q z)^ell)) ^
      (2 * Cryptopals.SEAEtaParameters.sourceS ell) := by
  let s := Cryptopals.SEAEtaParameters.sourceS ell
  let v := Cryptopals.SEAEtaParameters.sourceV ell
  let a := Function.Periodic.qParam 24 z
  let b := eulerFunction (q z)
  let c := Function.Periodic.qParam 24 ((ell : ℂ) * z)
  let d := eulerFunction ((q z)^ell)
  have scaled := Cryptopals.SEAEtaFricke.scaled_upper z ell positive upper
  have cNonzero : c ≠ 0 := by
    exact Complex.exp_ne_zero _
  have dNonzero : d ≠ 0 := by
    simpa only [Cryptopals.SEAEtaAnalyticExpansion.q_scaled] using
      (Cryptopals.SEAEtaAnalyticExpansion.euler_at_q_ne_zero _ scaled)
  have factor : a^(2*s) * (q z)^v = c^(2*s) :=
    source_q_pole_identity z ell positive
  rw [Cryptopals.SEAEtaAnalyticExpansion.analytic_quotient_euler
    z ell s positive upper]
  change ((a*b)/(c*d))^(2*s) * (q z)^v = (b/d)^(2*s)
  rw [div_pow, div_pow, mul_pow, mul_pow]
  field_simp [cNonzero, dNonzero]
  calc
    a^(2*s) * b^(2*s) * (q z)^v =
        (a^(2*s) * (q z)^v) * b^(2*s) := by ring
    _ = c^(2*s) * b^(2*s) := by rw [factor]
    _ = b^(2*s) * c^(2*s) := by ring

/-- The analytic eta quotient is evaluated from the same pentagonal
coefficient stream as the formal source, including its exact pole shift. -/
theorem analytic_quotient_pentagonal_tsum (z : ℂ) (ell : ℕ)
    (positive : 0 < ell) (upper : z ∈ UpperHalfPlane.upperHalfPlaneSet) :
    Cryptopals.SEAEtaFricke.analyticEtaQuotient z ell
        (Cryptopals.SEAEtaParameters.sourceS ell) *
      (q z) ^ Cryptopals.SEAEtaParameters.sourceV ell =
    ((∑' n : ℕ, (PowerSeries.pentagonalSeries ℂ).coeff n * (q z)^n) /
      (∑' n : ℕ, (PowerSeries.pentagonalSeries ℂ).coeff n *
        ((q z)^ell)^n)) ^
      (2 * Cryptopals.SEAEtaParameters.sourceS ell) := by
  rw [analytic_quotient_pole z ell positive upper]
  rfl

end Cryptopals.SEAEtaAnalyticPole
