import SEAEtaFormalUnit
import SEAEtaJTriangular
import SEAEtaBinaryPower

/-! The integer `E4` divisor stream and the normalized `j` unit used by
the Python/C# eta generators. The finite coefficient operations here model
their low-first multiplication and inverse. The global analytic identity
with the classical modular invariant is a separate obligation. -/

namespace Cryptopals.SEAEtaJUnit

open Cryptopals.SEAEtaPhase Cryptopals.SEAEtaFormalLaurent
open Cryptopals.SEAEtaPowerStreams Cryptopals.SEAEtaFormalUnit
open Cryptopals.SEAEtaBinaryPower

variable {R : Type*} [CommRing R]

/-- The coefficient formula used by the generators' nested divisor loop. -/
def e4Coefficient (n : Nat) : R :=
  if n = 0 then 1 else
    ∑ d ∈ Finset.range (n+1),
      if 0 < d ∧ d ∣ n then (240 : R) * (d : R)^3 else 0

theorem e4_constant : e4Coefficient (R := R) 0 = 1 := by
  simp [e4Coefficient]

/-- A cell of the source's `for divisor in range(1, precision)` loop.
For a positive output index, that loop adds `240*d^3` precisely when
`d` divides the index. -/
def sourceE4Cell (precision n : Nat) : R :=
  if n = 0 then 1 else if n < precision then
    ∑ d ∈ Finset.range precision,
      if 0 < d ∧ d ∣ n then (240 : R) * (d : R)^3 else 0
  else 0

theorem source_e4_cell_correct (precision n : Nat) (inside : n < precision) :
    sourceE4Cell (R := R) precision n = e4Coefficient (R := R) n := by
  by_cases zero : n = 0
  · simp [sourceE4Cell, e4Coefficient, zero]
  simp only [sourceE4Cell, e4Coefficient, zero, ite_false, inside, ite_true]
  let f : Nat → R := fun d =>
    if 0 < d ∧ d ∣ n then (240 : R) * (d : R)^3 else 0
  have lower : n+1 ≤ precision := by omega
  obtain ⟨extra, identity⟩ := Nat.exists_eq_add_of_le lower
  rw [identity, Finset.sum_range_add]
  have tail : (∑ d ∈ Finset.range extra, f (n+1+d)) = 0 := by
    apply Finset.sum_eq_zero
    intro d _
    have greater : n < n+1+d := by omega
    have notDivides : ¬ (n+1+d) ∣ n := by
      intro divides
      have positive : 0 < n := by omega
      have bound := Nat.le_of_dvd positive divides
      omega
    simp [f, notDivides]
  simpa [f] using tail

theorem source_e4_prefix (precision : Nat) :
    finitePrefix (sourceE4Cell (R := R) precision) precision =
      finitePrefix (e4Coefficient (R := R)) precision := by
  funext n
  by_cases inside : n < precision
  · simp only [finitePrefix, ite_eq_left inside]
    exact source_e4_cell_correct precision n inside
  · simp [finitePrefix, inside]

/-- The coefficient stream computed by `E4^3 / eta^24`. -/
noncomputable def jUnitCoefficient (n : Nat) : R :=
  convolutionCoefficient
    (powerStream (e4Coefficient (R := R)) 3)
    (inverseUnitCoefficient
      (powerStream (etaCoefficients (R := R)) 24)) n

noncomputable def jUnitFormal : PowerSeries R :=
  (formalPower (e4Coefficient (R := R)))^3 *
    formalPower (inverseUnitCoefficient
      (powerStream (etaCoefficients (R := R)) 24))

theorem eta_power_constant :
    powerStream (etaCoefficients (R := R)) 24 0 = 1 := by
  exact Cryptopals.SEAEtaJTriangular.power_stream_constant_one
    (etaCoefficients (R := R)) eta_constant 24

theorem eta24_inverse :
    formalPower (powerStream (etaCoefficients (R := R)) 24) *
      formalPower (inverseUnitCoefficient
        (powerStream (etaCoefficients (R := R)) 24)) = 1 := by
  ext n
  rw [power_product_coefficient,
    inverse_unit_convolution_right _ eta_power_constant]
  cases n <;> simp

/-- A formal quotient identity, with no analytic modular claim. -/
theorem j_unit_formal_quotient :
    jUnitFormal (R := R) * (PowerSeries.pentagonalSeries R)^24 =
      (formalPower (e4Coefficient (R := R)))^3 := by
  have etaSeries : formalPower (etaCoefficients (R := R)) =
      PowerSeries.pentagonalSeries R := by
    ext n
    simp [formalPower, etaCoefficients]
  rw [← etaSeries, ← power_stream_formal]
  calc
    jUnitFormal (R := R) *
        formalPower (powerStream (etaCoefficients (R := R)) 24) =
      (formalPower (e4Coefficient (R := R)))^3 *
        (formalPower (inverseUnitCoefficient
          (powerStream (etaCoefficients (R := R)) 24)) *
          formalPower (powerStream (etaCoefficients (R := R)) 24)) := by
            simp only [jUnitFormal, mul_assoc]
    _ = _ := by
      rw [mul_comm (formalPower (inverseUnitCoefficient _))
        (formalPower (powerStream (etaCoefficients (R := R)) 24)),
        eta24_inverse, mul_one]

theorem j_unit_constant : jUnitCoefficient (R := R) 0 = 1 := by
  simp [jUnitCoefficient, convolutionCoefficient,
    Cryptopals.SEAEtaJTriangular.power_stream_constant_one,
    e4_constant, inverseUnitCoefficient]

theorem j_unit_formal_coefficient (n : Nat) :
    PowerSeries.coeff n (jUnitFormal (R := R)) =
      jUnitCoefficient (R := R) n := by
  rw [jUnitFormal, ← power_stream_formal,
    power_product_coefficient]
  rfl

/-- A finite low-first implementation retaining `precision` cells. -/
noncomputable def finiteJUnitCell (precision n : Nat) : R :=
  convolutionCoefficient
    (finitePowerStream (e4Coefficient (R := R)) precision 3)
    (finitePrefix
      (inverseUnitCoefficient
        (finitePowerStream (etaCoefficients (R := R)) precision 24))
      precision) n

theorem finite_j_unit_correct (precision n : Nat) (inside : n < precision) :
    finiteJUnitCell (R := R) precision n =
      PowerSeries.coeff n (jUnitFormal (R := R)) := by
  rw [j_unit_formal_coefficient]
  unfold finiteJUnitCell jUnitCoefficient
  rw [finite_power_stream_exact,
    convolution_finite_prefix
      (powerStream (e4Coefficient (R := R)) 3)
      (inverseUnitCoefficient
        (finitePowerStream (etaCoefficients (R := R)) precision 24))
      precision n inside]
  unfold convolutionCoefficient
  apply Finset.sum_congr rfl
  intro k member
  have retained : n-k < precision := by omega
  congr 1
  rw [finite_power_stream_exact,
    inverse_unit_finite_prefix _ precision (n-k) retained]

/-- The source-shaped E4 divisor cells and Euler-pentagonal eta cells
give the same retained normalized `j` coefficient as the formal quotient. -/
noncomputable def sourceJUnitCell (precision n : Nat) : R :=
  convolutionCoefficient
    (finitePowerStream (sourceE4Cell (R := R) precision) precision 3)
    (finitePrefix
      (inverseUnitCoefficient
        (finitePowerStream (fun k => (Cryptopals.SEAEtaSourceLoop.whileCell precision k : R))
          precision 24))
      precision) n

theorem source_j_unit_correct (precision n : Nat)
    (positive : 0 < precision) (inside : n < precision) :
    sourceJUnitCell (R := R) precision n =
      PowerSeries.coeff n (jUnitFormal (R := R)) := by
  have e4Same := Cryptopals.SEAEtaFormalUnit.finite_power_congr
    (sourceE4Cell (R := R) precision) (e4Coefficient (R := R))
    precision 3 (source_e4_prefix precision)
  have etaSame := Cryptopals.SEAEtaFormalUnit.finite_power_congr
    (fun k => (Cryptopals.SEAEtaSourceLoop.whileCell precision k : R))
    (etaCoefficients (R := R)) precision 24
    (source_eta_prefix precision positive)
  unfold sourceJUnitCell
  rw [e4Same, etaSame]
  exact finite_j_unit_correct precision n inside

/-- The literal exponentiation-by-squaring route for the source's E4 cubing
and eta 24th power, with the same retained inverse and final product. -/
noncomputable def sourceBinaryJUnitCell (precision n : Nat) : R :=
  convolutionCoefficient
    (finitePrefix
      (sourceBinaryArray
        (finitePrefix (oneStream : Nat → R) precision)
        (finitePrefix (sourceE4Cell (R := R) precision) precision)
        precision 3) precision)
    (finitePrefix
      (inverseUnitCoefficient
        (finitePrefix
          (sourceBinaryArray
            (finitePrefix (oneStream : Nat → R) precision)
            (finitePrefix
              (fun k => (Cryptopals.SEAEtaSourceLoop.whileCell precision k : R))
              precision)
            precision 24) precision))
      precision) n

theorem source_binary_j_unit_correct (precision n : Nat)
    (positive : 0 < precision) (inside : n < precision) :
    sourceBinaryJUnitCell (R := R) precision n =
      PowerSeries.coeff n (jUnitFormal (R := R)) := by
  unfold sourceBinaryJUnitCell
  rw [source_binary_prefix_eq_repeated
        (sourceE4Cell (R := R) precision) precision 3,
      source_binary_prefix_eq_repeated
        (fun k => (Cryptopals.SEAEtaSourceLoop.whileCell precision k : R))
        precision 24]
  exact source_j_unit_correct precision n positive inside

/-- The source `jUnit` array can be used directly in the triangular
coefficient extraction: every retained descending cell is the corresponding
cell of the complete formal series. -/
theorem source_j_extraction_cell (precision weight n : Nat)
    (coefficients : Nat → R) (positive : 0 < precision)
    (inside : n < precision) :
    (∑ k ∈ Finset.range (n+1),
      coefficients k *
        finitePowerStream (sourceJUnitCell (R := R) precision)
          precision (weight-k) (n-k)) =
      Cryptopals.SEAEtaJTriangular.normalizedPolynomialCell
        (jUnitCoefficient (R := R)) coefficients weight n := by
  have samePrefix :
      finitePrefix (sourceJUnitCell (R := R) precision) precision =
      finitePrefix (jUnitCoefficient (R := R)) precision := by
    funext k
    by_cases retained : k < precision
    · simp only [finitePrefix, ite_eq_left retained]
      rw [source_j_unit_correct precision k positive retained,
        j_unit_formal_coefficient]
    · simp [finitePrefix, retained]
  calc
    _ = (∑ k ∈ Finset.range (n+1),
        coefficients k *
          finitePowerStream (jUnitCoefficient (R := R))
            precision (weight-k) (n-k)) := by
      apply Finset.sum_congr rfl
      intro k _
      rw [Cryptopals.SEAEtaFormalUnit.finite_power_congr
        (sourceJUnitCell (R := R) precision)
        (jUnitCoefficient (R := R)) precision (weight-k) samePrefix]
    _ = _ := Cryptopals.SEAEtaJTriangular.finite_j_cell_eq_normalized
      (jUnitCoefficient (R := R)) coefficients weight precision n inside

theorem source_binary_j_extraction_cell (precision weight n : Nat)
    (coefficients : Nat → R) (positive : 0 < precision)
    (inside : n < precision) :
    (∑ k ∈ Finset.range (n+1),
      coefficients k *
        finitePowerStream (sourceBinaryJUnitCell (R := R) precision)
          precision (weight-k) (n-k)) =
      Cryptopals.SEAEtaJTriangular.normalizedPolynomialCell
        (jUnitCoefficient (R := R)) coefficients weight n := by
  have samePrefix :
      finitePrefix (sourceBinaryJUnitCell (R := R) precision) precision =
      finitePrefix (sourceJUnitCell (R := R) precision) precision := by
    funext k
    by_cases retained : k < precision
    · simp only [finitePrefix, ite_eq_left retained]
      rw [source_binary_j_unit_correct precision k positive retained,
        source_j_unit_correct precision k positive retained]
    · simp [finitePrefix, retained]
  calc
    _ = (∑ k ∈ Finset.range (n+1),
        coefficients k *
          finitePowerStream (sourceJUnitCell (R := R) precision)
            precision (weight-k) (n-k)) := by
      apply Finset.sum_congr rfl
      intro k _
      rw [Cryptopals.SEAEtaFormalUnit.finite_power_congr
        (sourceBinaryJUnitCell (R := R) precision)
        (sourceJUnitCell (R := R) precision) precision (weight-k) samePrefix]
    _ = _ := source_j_extraction_cell precision weight n coefficients positive inside

/-- The same source binary loop computes the ordinary eta-quotient power
used in every Newton power-sum row, not only the E4 and eta inputs to `j`. -/
noncomputable def sourceBinaryEtaUnitCell
    (precision ell s n : Nat) : R :=
  sourceBinaryArray
    (finitePrefix (oneStream : Nat → R) precision)
    (finitePrefix (sourceQuotientCell (R := R) precision ell) precision)
    precision (2*s) n

theorem source_binary_eta_unit_correct
    (precision ell s n : Nat) (positivePrecision : 0 < precision)
    (positiveEll : 0 < ell) (inside : n < precision) :
    sourceBinaryEtaUnitCell (R := R) precision ell s n =
      PowerSeries.coeff n ((formalQuotient (R := R) ell)^(2*s)) := by
  rw [sourceBinaryEtaUnitCell,
    source_binary_power_eq_repeated
      (sourceQuotientCell (R := R) precision ell) precision (2*s) n inside]
  exact source_unit_cell_correct precision ell s n
    positivePrecision positiveEll inside

end Cryptopals.SEAEtaJUnit
