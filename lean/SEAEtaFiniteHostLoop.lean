import SEAEtaTargetRowSpecialization

import Mathlib.Tactic

set_option autoImplicit false

/-! The Python and C# eta generators keep fixed-precision ordinary and
reciprocal power arrays, then select one cell from each. This bridge
identifies that literal finite-array selection with the integral target
cell, without requiring a root of unity in the coefficient ring. -/
namespace Cryptopals.SEAEtaFiniteHostLoop

open SEAEtaPhase
open SEAEtaPowerStreams
open SEAEtaFormalLaurent
open SEAEtaFormalUnit
open SEAEtaTargetRowSpecialization

noncomputable def finiteTargetCell {R : Type*} [CommRing R]
    (ell s v i precision n : ℕ) : R :=
  let unit := sourceUnitCell (R := R) (ell * precision) ell s
  let reciprocal := inverseUnitCoefficient (finitePrefix unit precision)
  (ell : R) *
      (finitePowerStream unit (ell * precision) i)
        (sourceIndex ell v i n) +
    if i * v + i * v / ell ≤ n then
      (ell : R) ^ (s * i) *
        (finitePowerStream reciprocal precision i)
          (n - (i * v + i * v / ell))
    else 0

theorem finite_target_cell_eq_target_cell {R : Type*} [CommRing R]
    (ell s v i precision n : ℕ)
    (positive : 0 < ell) (inside : n < precision) :
    finiteTargetCell (R := R) ell s v i precision n =
      targetCell (R := R) ell s v i precision n := by
  have hsource : sourceIndex ell v i n < ell * precision :=
    source_index_within_expanded ell v i n precision positive inside
  have hexceptional : n - (i * v + i * v / ell) < precision :=
    lt_of_le_of_lt (Nat.sub_le n _) inside
  dsimp [finiteTargetCell, targetCell]
  rw [finite_power_stream_exact, finite_power_stream_exact]
  simp only [finitePrefix, hsource, ite_true]
  by_cases guard : i * v + i * v / ell ≤ n
  · simp [guard, hexceptional]
  · simp [guard]

theorem finite_target_cell_cast
    (p ell s v i precision n : ℕ)
    (positive : 0 < ell) (inside : n < precision) :
    ((finiteTargetCell (R := ℤ) ell s v i precision n : ℤ) : ZMod p) =
      finiteTargetCell (R := ZMod p) ell s v i precision n := by
  rw [finite_target_cell_eq_target_cell ell s v i precision n positive inside,
    target_cell_cast,
    finite_target_cell_eq_target_cell ell s v i precision n positive inside]

end Cryptopals.SEAEtaFiniteHostLoop
