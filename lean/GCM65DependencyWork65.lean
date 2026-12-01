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

end Cryptopals.GCM65DependencyWork65
