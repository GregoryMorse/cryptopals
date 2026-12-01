import GCM64PackedDependency

set_option autoImplicit false
set_option maxRecDepth 10000

namespace Cryptopals.GCM65DependencyWork65

open Cryptopals.GCMLengthExtension
open Cryptopals.GCM64PackedDependency

def visibleOutput (output : Fin 17) : Fin 32 :=
  ⟨output.val, by omega⟩

/-- One of the 17 × 128 packed equations in the Challenge 65 source. The
second component counts the fixed-width manual parity loop for every one
of its 2,176 editable-bit coefficients. -/
def countedCandidateEquation (output : Fin 17) (candidate : Fin 128) :
    Nat × Nat :=
  (candidateEquation (visibleOutput output) (inputBitWord candidate).toNat,
    ∑ _position : Fin 2176, (List.range 128).length)

theorem counted_candidate_result (output : Fin 17) (candidate : Fin 128) :
    (countedCandidateEquation output candidate).1 =
      candidateEquation (visibleOutput output)
        (inputBitWord candidate).toNat := by
  simp only [countedCandidateEquation]

theorem counted_candidate_shifted_coefficient
    (output : Fin 17) (candidate : Fin 128)
    (power : Fin 17) (delta : Fin 128) :
    (countedCandidateEquation output candidate).1.testBit
      (variableIndex power delta).val =
        decide (shiftedDotLoop 128
          (mapRow (visibleOutput output) power delta)
          (inputBitWord candidate).toNat = 1) := by
  rw [counted_candidate_result]
  exact candidateEquation_shiftedDot _ _ power delta

theorem counted_candidate_bit_visits (output : Fin 17)
    (candidate : Fin 128) :
    (countedCandidateEquation output candidate).2 = 278528 := by
  norm_num [countedCandidateEquation]

/-- All 2,176 dependency equations, each with 2,176 coefficients and a
128-bit manual dot loop per coefficient. -/
def dependencyBitVisits : Nat :=
  ∑ output : Fin 17, ∑ candidate : Fin 128,
    (countedCandidateEquation output candidate).2

theorem dependency_bit_visits_exact :
    dependencyBitVisits = 606076928 := by
  norm_num [dependencyBitVisits, counted_candidate_bit_visits]

/-- Each of the 2,176 equations packs 2,176 Boolean coefficients. -/
def dependencyCells : Nat :=
  ∑ _output : Fin 17, ∑ _candidate : Fin 128,
    ∑ _position : Fin 2176, 1

theorem dependency_cells_exact : dependencyCells = 4734976 := by
  norm_num [dependencyCells]

/-- Manual 128-bit dot: two shifts, two masks, one one-bit product, one
parity addition and one reduction per input bit. Packing a coefficient
charges one at-most-2,176-bit shift and one OR. The fast popcount route
may be used by the hosts; this is its independent manual proof route. -/
def dependencySourceShapeBitUnits : Nat :=
  (7 * 128) * dependencyBitVisits + (2 * 2176) * dependencyCells

theorem dependency_source_shape_bit_units_exact :
    dependencySourceShapeBitUnits = 563651543040 := by
  norm_num [dependencySourceShapeBitUnits,
    dependency_bit_visits_exact, dependency_cells_exact]

end Cryptopals.GCM65DependencyWork65
