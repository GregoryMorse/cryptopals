import SEAEtaFormalLaurent

/-! Root-of-unity twists of the eta quotient's formal Laurent expansion.
This identifies the ordinary conjugate power-sum coefficients with the
host's selected finite-array cells. Analytic eta modularity and the
exceptional conjugate's modular-fiber interpretation remain separate. -/

namespace Cryptopals.SEAEtaConjugates

open Cryptopals.SEAEtaPhase Cryptopals.SEAEtaFormalLaurent

theorem formal_laurent_coefficient {R : Type*} [CommSemiring R]
    (weight : Nat) (coefficients : Nat → R) (exponent : Int) :
    (formalLaurent weight coefficients).coeff exponent =
      if exponent + (weight : Int) < 0 then 0
      else coefficients (exponent + (weight : Int)).toNat := by
  rw [formalLaurent, HahnSeries.coeff_single_mul]
  simp only [one_mul]
  have shifted : exponent - (-(weight : Int)) =
      exponent + (weight : Int) := by ring
  rw [shifted, PowerSeries.coeff_coe]
  by_cases negative : exponent + (weight : Int) < 0
  · simp [negative]
  · rw [ite_eq_right negative]
    have index : (exponent + (weight : Int)).natAbs =
        (exponent + (weight : Int)).toNat := by omega
    rw [index, formalPower, PowerSeries.coeff_mk]
    simp [negative]

/-- One ordinary root-of-unity conjugate of a formal Laurent stream in the
variable `t=q^(1/ell)`. Its pole is `weight`; the twist acts on the full
Laurent exponent, including negative ones. -/
noncomputable def twistedConjugate {F : Type*} [Field F]
    (zeta : Fˣ) (weight r : Nat) (coefficients : Nat → F) : LaurentSeries F :=
  formalLaurent weight (fun source =>
    (((zeta^((source : Int)-(weight : Int)) : Fˣ) : F)^r) * coefficients source)

theorem twisted_conjugate_coefficient {F : Type*} [Field F]
    (zeta : Fˣ) (weight r : Nat) (coefficients : Nat → F)
    (exponent : Int) (inside : 0 ≤ exponent + (weight : Int)) :
    (twistedConjugate zeta weight r coefficients).coeff exponent =
      (((zeta^exponent : Fˣ) : F)^r) *
        coefficients (exponent + (weight : Int)).toNat := by
  unfold twistedConjugate
  rw [formal_laurent_coefficient]
  have notNegative : ¬ exponent + (weight : Int) < 0 := by omega
  rw [ite_eq_right notNegative]
  have phase :
      (((exponent + (weight : Int)).toNat : Nat) : Int) -
        (weight : Int) = exponent := by omega
  rw [phase]

/-- The ordinary conjugates' power sum cancels every Laurent exponent that
is not divisible by `ell`, at any coefficient above the shared pole. -/
theorem ordinary_conjugate_sum_coefficient {F : Type*} [Field F]
    (zeta : Fˣ) (ell weight : Nat) (primitive : IsPrimitiveRoot zeta ell)
    (coefficients : Nat → F) (exponent : Int)
    (inside : 0 ≤ exponent + (weight : Int)) :
    (∑ r ∈ Finset.range ell,
      twistedConjugate zeta weight r coefficients).coeff exponent =
        if (ell : Int) ∣ exponent then
          (ell : F) * coefficients (exponent + (weight : Int)).toNat
        else 0 := by
  rw [HahnSeries.coeff_sum]
  calc
    _ = ∑ r ∈ Finset.range ell,
          (((zeta^exponent : Fˣ) : F)^r) *
            coefficients (exponent + (weight : Int)).toNat := by
        apply Finset.sum_congr rfl
        intro r _
        exact twisted_conjugate_coefficient zeta weight r coefficients exponent inside
    _ = _ := coefficient_filter zeta ell primitive exponent
      (coefficients (exponent + (weight : Int)).toNat)

theorem ordinary_conjugate_sum_all_exponents {F : Type*} [Field F]
    (zeta : Fˣ) (ell weight : Nat) (primitive : IsPrimitiveRoot zeta ell)
    (coefficients : Nat → F) (exponent : Int) :
    (∑ r ∈ Finset.range ell,
      twistedConjugate zeta weight r coefficients).coeff exponent =
        if exponent + (weight : Int) < 0 then 0
        else if (ell : Int) ∣ exponent then
          (ell : F) * coefficients (exponent + (weight : Int)).toNat
        else 0 := by
  by_cases below : exponent + (weight : Int) < 0
  · rw [HahnSeries.coeff_sum]
    have vanishes : (∑ r ∈ Finset.range ell,
        (twistedConjugate zeta weight r coefficients).coeff exponent) = 0 := by
      apply Finset.sum_eq_zero
      intro r _
      unfold twistedConjugate
      rw [formal_laurent_coefficient, ite_eq_left below]
    simpa [below] using vanishes
  · have inside : 0 ≤ exponent + (weight : Int) := by omega
    rw [ordinary_conjugate_sum_coefficient zeta ell weight primitive
      coefficients exponent inside]
    simp [below]

/-- At the Newton row's Laurent exponent, the surviving ordinary-conjugate
coefficient is exactly the host's `ell * f_power[sourceIndex]` read. -/
theorem ordinary_conjugate_sum_host_cell {F : Type*} [Field F]
    (zeta : Fˣ) (ell v i n : Nat) (primitive : IsPrimitiveRoot zeta ell)
    (positive : 0 < ell) (coefficients : Nat → F) :
    (∑ r ∈ Finset.range ell,
      twistedConjugate zeta (i*v) r coefficients).coeff
        ((ell : Int) * ((n : Int)-((i*v/ell : Nat) : Int))) =
      (ell : F) * coefficients (sourceIndex ell v i n) := by
  let exponent : Int :=
    (ell : Int) * ((n : Int)-((i*v/ell : Nat) : Int))
  have source : exponent + (i*v : Int) =
      (sourceIndex ell v i n : Int) := by
    exact (source_index_eq_signed ell v i n positive).symm
  have inside : 0 ≤ exponent + (i*v : Int) := by
    rw [source]
    exact Int.natCast_nonneg _
  have divides : (ell : Int) ∣ exponent := by
    refine ⟨(n : Int)-((i*v/ell : Nat) : Int), ?_⟩
    rfl
  change (∑ r ∈ Finset.range ell,
    twistedConjugate zeta (i*v) r coefficients).coeff exponent = _
  rw [ordinary_conjugate_sum_coefficient zeta ell (i*v) primitive
    coefficients exponent inside, ite_eq_left divides]
  have index : (exponent + (i*v : Int)).toNat =
      sourceIndex ell v i n := by
    rw [source]
    simp
  simpa only [Nat.cast_mul] using
    congrArg (fun k => (ell : F) * coefficients k) index

/-- The host allocates exactly `ell*precision` ordinary-series cells. At
every retained Newton cell the finite array supplies the same coefficient
as the untruncated formal conjugate sum. -/
theorem ordinary_conjugate_sum_finite_array {F : Type*} [Field F]
    (zeta : Fˣ) (ell v i n precision : Nat)
    (primitive : IsPrimitiveRoot zeta ell) (positive : 0 < ell)
    (inside : n < precision) (coefficients : Nat → F) :
    (∑ r ∈ Finset.range ell,
      twistedConjugate zeta (i*v) r
        (finitePrefix coefficients (ell*precision))).coeff
          ((ell : Int) * ((n : Int)-((i*v/ell : Nat) : Int))) =
      (ell : F) * coefficients (sourceIndex ell v i n) := by
  rw [ordinary_conjugate_sum_host_cell zeta ell v i n primitive positive]
  simp [finitePrefix,
    source_index_within_expanded ell v i n precision positive inside]

/-- The exceptional conjugate contributes a positive Laurent shift times
the reciprocal unit series, with the scalar `ell^(s*i)` supplied by the
eta transformation contract. -/
noncomputable def exceptionalConjugate {F : Type*} [Field F]
    (weight : Nat) (scale : F) (reciprocal : Nat → F) : LaurentSeries F :=
  HahnSeries.single (weight : Int) scale *
    (formalPower reciprocal : LaurentSeries F)

theorem exceptional_conjugate_coefficient {F : Type*} [Field F]
    (weight : Nat) (scale : F) (reciprocal : Nat → F) (exponent : Int) :
    (exceptionalConjugate weight scale reciprocal).coeff exponent =
      if exponent < (weight : Int) then 0
      else scale * reciprocal (exponent-(weight : Int)).toNat := by
  unfold exceptionalConjugate
  rw [HahnSeries.coeff_single_mul, PowerSeries.coeff_coe]
  by_cases below : exponent < (weight : Int)
  · have negative : exponent-(weight : Int) < 0 := by omega
    simp [below, negative]
  · have nonnegative : 0 ≤ exponent-(weight : Int) := by omega
    have index : (exponent-(weight : Int)).natAbs =
        (exponent-(weight : Int)).toNat := by omega
    simp [below, index, formalPower, PowerSeries.coeff_mk]

/-- Under the host's guard, the exceptional Laurent coefficient is exactly
the reciprocal-array entry read by Python and C#; outside it the coefficient
vanishes. The array bound follows from the retained Newton index. -/
theorem exceptional_conjugate_finite_array {F : Type*} [Field F]
    (ell v i n precision : Nat) (inside : n < precision)
    (scale : F) (reciprocal : Nat → F) :
    let exponent : Int := (n : Int)-((i*v/ell : Nat) : Int)
    (exceptionalConjugate (i*v) scale
      (finitePrefix reciprocal precision)).coeff exponent =
      if (i*v : Int) ≤ exponent then
        scale * reciprocal (exponent-(i*v : Int)).toNat else 0 := by
  let exponent : Int := (n : Int)-((i*v/ell : Nat) : Int)
  change (exceptionalConjugate (i*v) scale
      (finitePrefix reciprocal precision)).coeff exponent =
    if (i*v : Int) ≤ exponent then
      scale * reciprocal (exponent-(i*v : Int)).toNat else 0
  rw [exceptional_conjugate_coefficient]
  by_cases guard : (i*v : Int) ≤ exponent
  · have safe := exceptional_reciprocal_index_safe ell v i n precision inside guard
    change 0 ≤ exponent-(i*v : Int) ∧
      exponent-(i*v : Int) < precision at safe
    have indexBound :
        (exponent-(i*v : Int)).toNat < precision := by
      omega
    have notBelow : ¬ exponent < (i*v : Int) := by omega
    simp [guard, notBelow, finitePrefix, indexBound]
  · have below : exponent < (i*v : Int) := by omega
    simp [guard, below]

/-- Both contributions to the host's power-sum row, at every retained
coefficient: the `ell` ordinary twists and the guarded exceptional inverse. -/
theorem full_power_sum_host_cell {F : Type*} [Field F]
    (zeta : Fˣ) (ell v i n precision : Nat)
    (primitive : IsPrimitiveRoot zeta ell) (positive : 0 < ell)
    (inside : n < precision) (unitPower reciprocalPower : Nat → F)
    (scale : F) :
    let exponent : Int := (n : Int)-((i*v/ell : Nat) : Int)
    (∑ r ∈ Finset.range ell,
      twistedConjugate zeta (i*v) r
        (finitePrefix unitPower (ell*precision))).coeff
          ((ell : Int)*exponent) +
      (exceptionalConjugate (i*v) scale
        (finitePrefix reciprocalPower precision)).coeff exponent =
      (ell : F)*unitPower (sourceIndex ell v i n) +
        if (i*v : Int) ≤ exponent then
          scale*reciprocalPower (exponent-(i*v : Int)).toNat else 0 := by
  let exponent : Int := (n : Int)-((i*v/ell : Nat) : Int)
  change (∑ r ∈ Finset.range ell,
      twistedConjugate zeta (i*v) r
        (finitePrefix unitPower (ell*precision))).coeff
          ((ell : Int)*exponent) +
      (exceptionalConjugate (i*v) scale
        (finitePrefix reciprocalPower precision)).coeff exponent = _
  rw [ordinary_conjugate_sum_finite_array zeta ell v i n precision
    primitive positive inside unitPower]
  rw [exceptional_conjugate_finite_array ell v i n precision inside
    scale reciprocalPower]

end Cryptopals.SEAEtaConjugates
