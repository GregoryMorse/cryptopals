import SEAEtaFormalUnit

/-! Refine the actual eta generator's unit and reciprocal arrays to the
formal conjugate power-sum row. The transformation scalar and modular
interpretation are deliberately left as explicit later obligations. -/

namespace Cryptopals.SEAEtaHostRow

open Cryptopals.SEAEtaPhase Cryptopals.SEAEtaFormalLaurent
open Cryptopals.SEAEtaPowerStreams Cryptopals.SEAEtaFormalUnit
open Cryptopals.SEAEtaConjugates

variable {F : Type*} [Field F]

noncomputable def exactUnit (ell s n : Nat) : F :=
  PowerSeries.coeff n ((formalQuotient (R := F) ell)^(2*s))

noncomputable def sourceReciprocal (ell s precision n : Nat) : F :=
  inverseUnitCoefficient
    (finitePrefix
      (sourceUnitCell (R := F) (ell*precision) ell s) precision) n

theorem exact_unit_formal (ell s : Nat) :
    formalPower (exactUnit (F := F) ell s) =
      (formalQuotient (R := F) ell)^(2*s) := by
  ext n
  simp [formalPower, exactUnit]

theorem formal_quotient_constant (ell : Nat) (positiveEll : 0 < ell) :
    PowerSeries.constantCoeff (formalQuotient (R := F) ell) = 1 := by
  have product := congrArg (PowerSeries.constantCoeff (R := F))
    (formal_quotient_product (R := F) ell positiveEll)
  rw [map_mul] at product
  have subConstant := substituted_constant (R := F) ell positiveEll
  have etaConstant := eta_constant (R := F)
  change PowerSeries.coeff 0 (substitutedSeries (R := F) ell) = 1
    at subConstant
  change PowerSeries.coeff 0 (PowerSeries.pentagonalSeries F) = 1
    at etaConstant
  rw [PowerSeries.coeff_zero_eq_constantCoeff_apply] at subConstant etaConstant
  rw [subConstant, etaConstant, mul_one] at product
  exact product

theorem exact_unit_constant (ell s : Nat) (positiveEll : 0 < ell) :
    exactUnit (F := F) ell s 0 = 1 := by
  rw [exactUnit, PowerSeries.coeff_zero_eq_constantCoeff_apply, map_pow,
    formal_quotient_constant ell positiveEll, one_pow]

theorem exact_unit_reciprocal (ell s i : Nat) (positiveEll : 0 < ell) :
    ((formalQuotient (R := F) ell)^(2*s))^i *
      (formalPower (inverseUnitCoefficient (exactUnit (F := F) ell s)))^i = 1 := by
  rw [← exact_unit_formal]
  exact formal_reciprocal_powers _ (exact_unit_constant ell s positiveEll) i

theorem source_unit_prefix (ell s precision : Nat)
    (positiveEll : 0 < ell) (positivePrecision : 0 < precision) :
    finitePrefix (sourceUnitCell (R := F) (ell*precision) ell s)
        (ell*precision) =
      finitePrefix (exactUnit (F := F) ell s) (ell*precision) := by
  funext n
  by_cases inside : n < ell*precision
  · simp only [finitePrefix, ite_eq_left inside]
    exact source_unit_cell_correct (ell*precision) ell s n
      (Nat.mul_pos positiveEll positivePrecision) positiveEll inside
  · simp [finitePrefix, inside]

theorem source_reciprocal_prefix (ell s precision : Nat)
    (positiveEll : 0 < ell) (positivePrecision : 0 < precision) :
    finitePrefix (sourceReciprocal (F := F) ell s precision) precision =
      finitePrefix (inverseUnitCoefficient (exactUnit (F := F) ell s))
        precision := by
  have unitPrefix :
      finitePrefix (sourceUnitCell (R := F) (ell*precision) ell s)
        precision = finitePrefix (exactUnit (F := F) ell s) precision := by
    funext n
    by_cases inside : n < precision
    · have expanded : n < ell*precision := by
        have bound : precision ≤ ell*precision := by
          exact Nat.le_mul_of_pos_left precision positiveEll
        omega
      simp only [finitePrefix, ite_eq_left inside]
      exact source_unit_cell_correct (ell*precision) ell s n
        (Nat.mul_pos positiveEll positivePrecision) positiveEll expanded
    · simp [finitePrefix, inside]
  funext n
  by_cases inside : n < precision
  · simp only [finitePrefix, ite_eq_left inside]
    rw [sourceReciprocal, unitPrefix,
      inverse_unit_finite_prefix _ precision n inside]
  · simp [finitePrefix, inside]

theorem source_ordinary_power_prefix (ell s i precision : Nat)
    (positiveEll : 0 < ell) (positivePrecision : 0 < precision) :
    finitePowerStream (sourceUnitCell (R := F) (ell*precision) ell s)
        (ell*precision) i =
      finitePowerStream (exactUnit (F := F) ell s) (ell*precision) i :=
  finite_power_congr _ _ _ i
    (source_unit_prefix ell s precision positiveEll positivePrecision)

theorem source_reciprocal_power_prefix (ell s i precision : Nat)
    (positiveEll : 0 < ell) (positivePrecision : 0 < precision) :
    finitePowerStream (sourceReciprocal (F := F) ell s precision)
        precision i =
      finitePowerStream (inverseUnitCoefficient (exactUnit (F := F) ell s))
        precision i :=
  finite_power_congr _ _ _ i
    (source_reciprocal_prefix ell s precision positiveEll positivePrecision)

/-- The complete source-shaped power-sum row with both ordinary and
exceptional contributions, now stated directly in powers of the formal eta
quotient. The scalar is explicit because the analytic transformation law has
not yet been proved. -/
theorem source_host_row (zeta : Fˣ) (ell s v i n precision : Nat)
    (primitive : IsPrimitiveRoot zeta ell)
    (positiveEll : 0 < ell) (positivePrecision : 0 < precision)
    (inside : n < precision) (scale : F) :
    let exponent : Int := (n : Int)-((i*v/ell : Nat) : Int)
    (∑ r ∈ Finset.range ell,
      twistedConjugate zeta (i*v) r
        (finitePowerStream
          (sourceUnitCell (R := F) (ell*precision) ell s)
          (ell*precision) i)).coeff ((ell : Int)*exponent) +
      (exceptionalConjugate (i*v) scale
        (finitePowerStream
          (sourceReciprocal (F := F) ell s precision)
          precision i)).coeff exponent =
      (ell : F)*PowerSeries.coeff (sourceIndex ell v i n)
        (((formalQuotient (R := F) ell)^(2*s))^i) +
        if (i*v : Int) ≤ exponent then
          scale*PowerSeries.coeff (exponent-(i*v : Int)).toNat
            ((formalPower (inverseUnitCoefficient
              (exactUnit (F := F) ell s)))^i) else 0 := by
  rw [source_ordinary_power_prefix ell s i precision positiveEll positivePrecision,
    source_reciprocal_power_prefix ell s i precision
      positiveEll positivePrecision]
  simpa only [exact_unit_formal] using
    formal_unit_power_row zeta ell v i n precision primitive positiveEll
      inside (exactUnit (F := F) ell s) scale

end Cryptopals.SEAEtaHostRow
