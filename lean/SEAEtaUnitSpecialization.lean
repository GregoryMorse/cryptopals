import SEAEtaExtractionSpecialization
import SEAEtaFormalUnit
import SEAEtaJUnit

import Mathlib.Tactic

set_option autoImplicit false

/-! The source-shaped Euler substitution, quotient unit and finite eta
unit commute with reduction of their integer cells to ZMod. -/
namespace Cryptopals.SEAEtaUnitSpecialization

open SEAEtaPhase
open SEAEtaPowerStreams
open SEAEtaSubstitution
open SEAEtaFormalUnit
open SEAEtaExtractionSpecialization

theorem source_substitute_cast (p precision ell n : ℕ) :
    ((sourceSubstitute (R := ℤ) precision ell n : ℤ) : ZMod p) =
      sourceSubstitute (R := ZMod p) precision ell n := by
  simp [sourceSubstitute]

theorem source_quotient_cell_cast (p precision ell n : ℕ) :
    ((sourceQuotientCell (R := ℤ) precision ell n : ℤ) : ZMod p) =
      sourceQuotientCell (R := ZMod p) precision ell n := by
  let leftInt : ℕ → ℤ :=
    finitePrefix (fun k => (SEAEtaSourceLoop.whileCell precision k : ℤ))
      precision
  let rightInt : ℕ → ℤ :=
    finitePrefix
      (inverseUnitCoefficient
        (finitePrefix (sourceSubstitute (R := ℤ) precision ell) precision))
      precision
  let leftField : ℕ → ZMod p :=
    finitePrefix (fun k => (SEAEtaSourceLoop.whileCell precision k : ZMod p))
      precision
  let rightField : ℕ → ZMod p :=
    finitePrefix
      (inverseUnitCoefficient
        (finitePrefix (sourceSubstitute (R := ZMod p) precision ell) precision))
      precision
  change ((convolutionCoefficient leftInt rightInt n : ℤ) : ZMod p) =
    convolutionCoefficient leftField rightField n
  rw [convolution_cast]
  apply Finset.sum_congr rfl
  intro k _
  have hleft (j : ℕ) : (leftInt j : ZMod p) = leftField j := by
    dsimp [leftInt, leftField]
    rw [finite_prefix_cast]
  have hright (j : ℕ) : (rightInt j : ZMod p) = rightField j := by
    dsimp [rightInt, rightField]
    rw [finite_prefix_cast]
    by_cases hj : j < precision
    · simp only [finitePrefix, ite_eq_left hj]
      rw [inverse_unit_cast]
      congr 1
      funext t
      rw [finite_prefix_cast]
      by_cases ht : t < precision
      · simp [finitePrefix, ht, source_substitute_cast]
      · simp [finitePrefix, ht]
    · simp [finitePrefix, hj]
  simpa only using congrArg₂ (fun a b : ZMod p => a * b)
    (hleft k) (hright (n - k))

theorem source_unit_cell_cast (p precision ell s n : ℕ) :
    ((sourceUnitCell (R := ℤ) precision ell s n : ℤ) : ZMod p) =
      sourceUnitCell (R := ZMod p) precision ell s n := by
  change ((finitePowerStream (sourceQuotientCell (R := ℤ) precision ell)
      precision (2 * s) n : ℤ) : ZMod p) =
    finitePowerStream (sourceQuotientCell (R := ZMod p) precision ell)
      precision (2 * s) n
  rw [finite_power_stream_cast]
  congr 1
  funext k
  exact source_quotient_cell_cast p precision ell k

theorem eta_coefficient_cast (p n : ℕ) :
    ((etaCoefficients (R := ℤ) n : ℤ) : ZMod p) =
      etaCoefficients (R := ZMod p) n := by
  have hZ := SEAEtaSourceLoop.while_cell_cast (R := ℤ)
    (n + 1) n (by omega) (by omega)
  have hF := SEAEtaSourceLoop.while_cell_cast (R := ZMod p)
    (n + 1) n (by omega) (by omega)
  calc
    ((etaCoefficients (R := ℤ) n : ℤ) : ZMod p) =
        ((SEAEtaSourceLoop.whileCell (n + 1) n : ℤ) : ZMod p) := by
      exact congrArg (fun z : ℤ => (z : ZMod p)) hZ.symm
    _ = (SEAEtaSourceLoop.whileCell (n + 1) n : ZMod p) := by rfl
    _ = etaCoefficients (R := ZMod p) n := hF

theorem e4_coefficient_cast (p n : ℕ) :
    ((SEAEtaJUnit.e4Coefficient (R := ℤ) n : ℤ) : ZMod p) =
      SEAEtaJUnit.e4Coefficient (R := ZMod p) n := by
  simp [SEAEtaJUnit.e4Coefficient]

theorem j_unit_coefficient_cast (p n : ℕ) :
    ((SEAEtaJUnit.jUnitCoefficient (R := ℤ) n : ℤ) : ZMod p) =
      SEAEtaJUnit.jUnitCoefficient (R := ZMod p) n := by
  let e4Int : ℕ → ℤ :=
    powerStream (SEAEtaJUnit.e4Coefficient (R := ℤ)) 3
  let reciprocalInt : ℕ → ℤ :=
    inverseUnitCoefficient
      (powerStream (etaCoefficients (R := ℤ)) 24)
  let e4Field : ℕ → ZMod p :=
    powerStream (SEAEtaJUnit.e4Coefficient (R := ZMod p)) 3
  let reciprocalField : ℕ → ZMod p :=
    inverseUnitCoefficient
      (powerStream (etaCoefficients (R := ZMod p)) 24)
  change ((convolutionCoefficient e4Int reciprocalInt n : ℤ) : ZMod p) =
    convolutionCoefficient e4Field reciprocalField n
  rw [convolution_cast]
  apply Finset.sum_congr rfl
  intro k _
  have he4 (j : ℕ) : (e4Int j : ZMod p) = e4Field j := by
    dsimp [e4Int, e4Field]
    rw [power_stream_cast]
    congr 1
    funext t
    exact e4_coefficient_cast p t
  have hrecip (j : ℕ) : (reciprocalInt j : ZMod p) =
      reciprocalField j := by
    dsimp [reciprocalInt, reciprocalField]
    rw [inverse_unit_cast]
    congr 1
    funext t
    rw [power_stream_cast]
    congr 1
    funext s
    exact eta_coefficient_cast p s
  simpa only using congrArg₂ (fun a b : ZMod p => a * b)
    (he4 k) (hrecip (n - k))

theorem extracted_eta_row_cast (p weight steps n : ℕ)
    (target : ℕ → ℤ) :
    ((SEAEtaJExtraction.extractedPrefix
      (SEAEtaJUnit.jUnitCoefficient (R := ℤ)) target
      weight steps n : ℤ) : ZMod p) =
      SEAEtaJExtraction.extractedPrefix
        (SEAEtaJUnit.jUnitCoefficient (R := ZMod p))
        (fun k => (target k : ZMod p)) weight steps n := by
  rw [extracted_prefix_cast]
  congr 1
  funext k
  exact j_unit_coefficient_cast p k

end Cryptopals.SEAEtaUnitSpecialization
