import SEAEtaUnitSpecialization
import SEAEtaExceptionalScale

import Mathlib.Tactic

set_option autoImplicit false

/-! The weighted ordinary and exceptional target cells of the actual
eta generator are integral expressions. Their reduction gives the same
prime-field cells used by the direct finite-field construction. -/
namespace Cryptopals.SEAEtaTargetRowSpecialization

open SEAEtaPhase
open SEAEtaPowerStreams
open SEAEtaFormalUnit
open SEAEtaUnitSpecialization
open SEAEtaExtractionSpecialization
open SEAEtaConjugates

noncomputable def targetCell {R : Type*} [CommRing R]
    (ell s v i precision n : ℕ) : R :=
  let unit := sourceUnitCell (R := R) (ell * precision) ell s
  let reciprocal := inverseUnitCoefficient (finitePrefix unit precision)
  (ell : R) * (powerStream unit i) (sourceIndex ell v i n) +
    if i * v + i * v / ell ≤ n then
      (ell : R) ^ (s * i) *
        (powerStream reciprocal i) (n - (i * v + i * v / ell))
    else 0

theorem target_cell_cast (p ell s v i precision n : ℕ) :
    ((targetCell (R := ℤ) ell s v i precision n : ℤ) : ZMod p) =
      targetCell (R := ZMod p) ell s v i precision n := by
  let unitInt := sourceUnitCell (R := ℤ) (ell * precision) ell s
  let unitField := sourceUnitCell (R := ZMod p) (ell * precision) ell s
  let reciprocalInt := inverseUnitCoefficient (finitePrefix unitInt precision)
  let reciprocalField := inverseUnitCoefficient (finitePrefix unitField precision)
  have hunit (k : ℕ) : (unitInt k : ZMod p) = unitField k :=
    source_unit_cell_cast p (ell * precision) ell s k
  have hreciprocal (k : ℕ) :
      (reciprocalInt k : ZMod p) = reciprocalField k := by
    dsimp [reciprocalInt, reciprocalField]
    rw [inverse_unit_cast]
    congr 1
    funext t
    rw [finite_prefix_cast]
    by_cases ht : t < precision
    · simp [finitePrefix, ht, hunit]
    · simp [finitePrefix, ht]
  have hordinary (k : ℕ) :
      ((powerStream unitInt i k : ℤ) : ZMod p) =
        powerStream unitField i k := by
    rw [power_stream_cast]
    congr 1
    funext t
    exact hunit t
  have hexceptional (k : ℕ) :
      ((powerStream reciprocalInt i k : ℤ) : ZMod p) =
        powerStream reciprocalField i k := by
    rw [power_stream_cast]
    congr 1
    funext t
    exact hreciprocal t
  dsimp [targetCell]
  by_cases guard : i * v + i * v / ell ≤ n
  · simp only [guard, ite_true, Int.cast_add, Int.cast_mul,
      Int.cast_pow, Int.cast_natCast]
    rw [hordinary, hexceptional]
  · simp only [guard, ite_false, Int.cast_add, Int.cast_mul,
      Int.cast_natCast, Int.cast_zero]
    rw [hordinary]

theorem host_row_eq_target_cell {F : Type*} [Field F]
    (zeta : Fˣ) (ell s v i n precision : ℕ)
    (primitive : IsPrimitiveRoot zeta ell)
    (positive : 0 < ell) (inside : n < precision) :
    let exponent : ℤ := (n : ℤ) - ((i * v / ell : ℕ) : ℤ)
    (∑ r ∈ Finset.range ell,
      twistedConjugate zeta (i * v) r
        (finitePowerStream
          (sourceUnitCell (R := F) (ell * precision) ell s)
          (ell * precision) i)).coeff ((ell : ℤ) * exponent) +
      (exceptionalConjugate (i * v) ((ell : F) ^ (s * i))
        (finitePowerStream
          (SEAEtaHostRow.sourceReciprocal (F := F) ell s precision)
          precision i)).coeff exponent =
        targetCell (R := F) ell s v i precision n := by
  have h := powered_host_row zeta ell v i n precision primitive positive
    inside (sourceUnitCell (R := F) (ell * precision) ell s)
    (SEAEtaHostRow.sourceReciprocal (F := F) ell s precision)
    ((ell : F) ^ (s * i))
  dsimp only at h ⊢
  have guard : ((i * v : ℤ) ≤
      (n : ℤ) - ((i * v / ell : ℕ) : ℤ)) ↔
      i * v + i * v / ell ≤ n := by omega
  have index : (((n : ℤ) - ((i * v / ell : ℕ) : ℤ)) -
      (i * v : ℤ)).toNat = n - (i * v + i * v / ell) := by omega
  simp only [guard, index] at h
  exact h

theorem prime_field_host_row_eq_integer_cast
    (p : ℕ) [Fact (Nat.Prime p)] (zeta : (ZMod p)ˣ)
    (ell s v i n precision : ℕ)
    (primitive : IsPrimitiveRoot zeta ell)
    (positive : 0 < ell) (inside : n < precision) :
    let exponent : ℤ := (n : ℤ) - ((i * v / ell : ℕ) : ℤ)
    (∑ r ∈ Finset.range ell,
      twistedConjugate zeta (i * v) r
        (finitePowerStream
          (sourceUnitCell (R := ZMod p) (ell * precision) ell s)
          (ell * precision) i)).coeff ((ell : ℤ) * exponent) +
      (exceptionalConjugate (i * v) ((ell : ZMod p) ^ (s * i))
        (finitePowerStream
          (SEAEtaHostRow.sourceReciprocal (F := ZMod p) ell s precision)
          precision i)).coeff exponent =
        ((targetCell (R := ℤ) ell s v i precision n : ℤ) : ZMod p) := by
  exact (host_row_eq_target_cell zeta ell s v i n precision
    primitive positive inside).trans
      (target_cell_cast p ell s v i precision n).symm

theorem extracted_target_row_cast
    (p ell s v i precision weight steps n : ℕ) :
    ((SEAEtaJExtraction.extractedPrefix
      (SEAEtaJUnit.jUnitCoefficient (R := ℤ))
      (targetCell (R := ℤ) ell s v i precision)
      weight steps n : ℤ) : ZMod p) =
      SEAEtaJExtraction.extractedPrefix
        (SEAEtaJUnit.jUnitCoefficient (R := ZMod p))
        (targetCell (R := ZMod p) ell s v i precision)
        weight steps n := by
  rw [extracted_eta_row_cast]
  congr 1
  funext k
  exact target_cell_cast p ell s v i precision k

end Cryptopals.SEAEtaTargetRowSpecialization
