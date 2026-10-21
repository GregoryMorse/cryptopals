import SEAEtaSubstitution

/-! The eta-unit and its source substitution define an exact formal unit
quotient. This is algebra inside power series, before any analytic modular
transformation or isogeny-fiber interpretation. -/

namespace Cryptopals.SEAEtaFormalUnit

open Cryptopals.SEAEtaSourceLoop Cryptopals.SEAEtaSubstitution
open Cryptopals.SEAEtaPhase Cryptopals.SEAEtaFormalLaurent
open Cryptopals.SEAEtaPowerStreams

variable {R : Type*} [CommRing R]

noncomputable def etaCoefficients (n : Nat) : R :=
  PowerSeries.coeff n (PowerSeries.pentagonalSeries R)

noncomputable def substitutedSeries (ell : Nat) : PowerSeries R :=
  PowerSeries.subst (PowerSeries.X ^ ell) (PowerSeries.pentagonalSeries R)

noncomputable def substitutedCoefficients (ell n : Nat) : R :=
  PowerSeries.coeff n (substitutedSeries (R := R) ell)

noncomputable def inverseSubstituted (ell n : Nat) : R :=
  inverseUnitCoefficient (substitutedCoefficients (R := R) ell) n

noncomputable def formalQuotient (ell : Nat) : PowerSeries R :=
  PowerSeries.pentagonalSeries R * formalPower (inverseSubstituted (R := R) ell)

theorem eta_constant : etaCoefficients (R := R) 0 = 1 := by
  change PowerSeries.coeff 0 (PowerSeries.pentagonalSeries R) = 1
  simpa [pentagonal_def] using
    (PowerSeries.coeff_pentagonalSeries_pentagonal (R := R) (k := 0))

theorem substituted_constant (ell : Nat) (positive : 0 < ell) :
    substitutedCoefficients (R := R) ell 0 = 1 := by
  have nonzero : ell ≠ 0 := Nat.ne_of_gt positive
  rw [substitutedCoefficients, substitutedSeries,
    PowerSeries.coeff_subst_X_pow nonzero]
  simp only [Nat.zero_div, dvd_zero, ↓reduceIte]
  change (algebraMap R R) (etaCoefficients (R := R) 0) = 1
  rw [eta_constant]
  simp

theorem source_substituted_prefix (precision ell : Nat)
    (positivePrecision : 0 < precision) (positiveEll : 0 < ell) :
    finitePrefix (sourceSubstitute (R := R) precision ell) precision =
      finitePrefix (substitutedCoefficients (R := R) ell) precision := by
  funext n
  by_cases inside : n < precision
  · simp only [finitePrefix, ite_eq_left inside]
    exact source_substitute_correct precision ell n
      positivePrecision positiveEll inside
  · simp [finitePrefix, inside]

theorem substituted_inverse_product (ell : Nat) (positive : 0 < ell) :
    substitutedSeries (R := R) ell *
      formalPower (inverseSubstituted (R := R) ell) = 1 := by
  ext n
  have identity : formalPower (substitutedCoefficients (R := R) ell) =
      substitutedSeries (R := R) ell := by
    ext m
    simp [formalPower, substitutedCoefficients]
  rw [← identity]
  rw [power_product_coefficient]
  change convolutionCoefficient (substitutedCoefficients (R := R) ell)
    (inverseUnitCoefficient (substitutedCoefficients (R := R) ell)) n = _
  rw [inverse_unit_convolution_right _ (substituted_constant ell positive)]
  cases n <;> simp

theorem formal_quotient_product (ell : Nat) (positive : 0 < ell) :
    formalQuotient (R := R) ell * substitutedSeries (R := R) ell =
      PowerSeries.pentagonalSeries R := by
  calc
    formalQuotient (R := R) ell * substitutedSeries (R := R) ell =
        PowerSeries.pentagonalSeries R *
          (substitutedSeries (R := R) ell *
            formalPower (inverseSubstituted (R := R) ell)) := by
      simp only [formalQuotient, mul_assoc]
      rw [mul_comm (formalPower _) (substitutedSeries ell)]
    _ = PowerSeries.pentagonalSeries R := by
      rw [substituted_inverse_product ell positive, mul_one]

theorem source_eta_prefix (precision : Nat) (positive : 0 < precision) :
    finitePrefix (fun n => (whileCell precision n : R)) precision =
      finitePrefix (etaCoefficients (R := R)) precision := by
  funext n
  by_cases inside : n < precision
  · simp only [finitePrefix, ite_eq_left inside]
    exact while_cell_cast precision n positive inside
  · simp [finitePrefix, inside]

noncomputable def sourceQuotientCell (precision ell n : Nat) : R :=
  convolutionCoefficient
    (finitePrefix (fun k => (whileCell precision k : R)) precision)
    (finitePrefix
      (inverseUnitCoefficient
        (finitePrefix (sourceSubstitute (R := R) precision ell) precision))
      precision) n

/-- This is precisely the host's low-first multiply of the eta array by the
manual inverse of the substituted eta array, at every retained cell. -/
theorem source_quotient_cell_correct (precision ell n : Nat)
    (positivePrecision : 0 < precision) (positiveEll : 0 < ell)
    (inside : n < precision) :
    sourceQuotientCell (R := R) precision ell n =
      PowerSeries.coeff n (formalQuotient (R := R) ell) := by
  have inversePrefix :
      finitePrefix
        (inverseUnitCoefficient
          (finitePrefix (sourceSubstitute (R := R) precision ell) precision))
        precision = finitePrefix (inverseSubstituted (R := R) ell) precision := by
    funext k
    by_cases inRange : k < precision
    · simp only [finitePrefix, ite_eq_left inRange]
      rw [source_substituted_prefix precision ell positivePrecision positiveEll,
        inverse_unit_finite_prefix _ precision k inRange]
      rfl
    · simp [finitePrefix, inRange]
  rw [sourceQuotientCell, source_eta_prefix precision positivePrecision,
    inversePrefix, convolution_finite_prefix _ _ precision n inside]
  have etaFormal : formalPower (etaCoefficients (R := R)) =
      PowerSeries.pentagonalSeries R := by
    ext k
    simp [formalPower, etaCoefficients]
  rw [formalQuotient, ← etaFormal, power_product_coefficient]

theorem finite_power_congr (left right : Nat → R) (precision i : Nat)
    (samePrefix : finitePrefix left precision = finitePrefix right precision) :
    finitePowerStream left precision i = finitePowerStream right precision i := by
  induction i with
  | zero => rfl
  | succ i ih =>
      funext n
      simp only [finitePowerStream]
      rw [ih, samePrefix]

noncomputable def sourceUnitCell (precision ell s n : Nat) : R :=
  finitePowerStream (sourceQuotientCell (R := R) precision ell)
    precision (2*s) n

/-- The complete eta-quotient `unit = quotient^(2*s)` calculation in the
finite host is a retained prefix of the corresponding actual formal power
series power. Its analytic modular transformation remains a separate gate. -/
theorem source_unit_cell_correct (precision ell s n : Nat)
    (positivePrecision : 0 < precision) (positiveEll : 0 < ell)
    (inside : n < precision) :
    sourceUnitCell (R := R) precision ell s n =
      PowerSeries.coeff n ((formalQuotient (R := R) ell)^(2*s)) := by
  let coefficients : Nat → R :=
    fun k => PowerSeries.coeff k (formalQuotient (R := R) ell)
  have samePrefix :
      finitePrefix (sourceQuotientCell (R := R) precision ell) precision =
        finitePrefix coefficients precision := by
    funext k
    by_cases inRange : k < precision
    · simp only [finitePrefix, ite_eq_left inRange]
      exact source_quotient_cell_correct precision ell k
        positivePrecision positiveEll inRange
    · simp [finitePrefix, inRange]
  have samePower := finite_power_congr
    (sourceQuotientCell (R := R) precision ell) coefficients
    precision (2*s) samePrefix
  rw [sourceUnitCell, samePower,
    finite_power_stream_exact, finitePrefix, ite_eq_left inside,
    power_stream_coefficient]
  have identity : formalPower coefficients = formalQuotient (R := R) ell := by
    ext k
    simp [coefficients, formalPower]
  rw [identity]

end Cryptopals.SEAEtaFormalUnit
