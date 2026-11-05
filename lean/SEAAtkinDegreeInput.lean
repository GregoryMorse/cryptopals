import SEAAtkinFrobeniusSeedWork
import SEAAtkinFiberInput
import SEAElkiesFixedInput

set_option autoImplicit false
set_option Elab.async false

/-! Derive the monic quotient domain from the equal-degree routine's
literal shape guard. A malformed canonical array is still an input;
the guard, rather than an externally supplied factorization, selects
the monic branch. The parent auxiliary-prime domain supplies ell>=1. -/
namespace Cryptopals.SEAAtkinDegreeInput

open SchoofIntBridge SchoofCanonicalCoefficients

structure Input (p : Nat) where
  cells : List Int
  canonical : Canonical p cells

def Shape (p ell : Nat) (input : Input p) : Prop := input.cells.length=ell+2 ∧ input.cells.getLast?=some 1

theorem decomposition (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input) :
    input.cells=input.cells.dropLast++[1] :=
  (SEAAtkinFiberInput.accepted_fiber_cells p ell input.cells shape.1 shape.2).1

theorem initial_length (p ell : Nat) (input : Input p) (shape : Shape p ell input) :
    input.cells.dropLast.length=ell+1 := by
  rw [List.length_dropLast,shape.1]
  omega

theorem initial_canonical (p : Nat) (input : Input p) : Canonical p input.cells.dropLast :=
  fun value member => input.canonical value (List.mem_of_mem_dropLast member)

theorem normalized (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input) :
    normalizeFieldArray p input.cells=input.cells := by
  unfold normalizeFieldArray
  rw [SEAElkiesFixedInput.reduce_fixed p input.cells input.canonical,decomposition p ell input shape]
  exact SchoofTrimWork.trim_append_nonzero _ 1 (by decide)

def quotient (p ell : Nat) (input : Input p) (level : 1≤ell) (shape : Shape p ell input) : SEAAtkinFrobeniusSeedWork.Input p :=
  ⟨input.cells.dropLast,initial_canonical p input,by rw [initial_length p ell input shape]; omega⟩

theorem quotient_length (p ell : Nat) (input : Input p) (level : 1≤ell) (shape : Shape p ell input) :
    (quotient p ell input level shape).initial.length=ell+1 := initial_length p ell input shape

theorem coefficient_bits (p : Nat) (input : Input p) : SEASeriesReductionWork.Bounded input.cells p.size := by
  intro value member
  exact SchoofCrtStepWork.canonical_bits value p p.size (input.canonical value member) (Nat.le_refl _)

theorem polynomial_domain (p ell : Nat) [Fact (Nat.Prime p)] (input : Input p) (shape : Shape p ell input) :
    (SchoofTorsionRing.fromCoefficients (castCoefficients p input.cells)).Monic ∧
      (SchoofTorsionRing.fromCoefficients (castCoefficients p input.cells)).natDegree=ell+1 := by
  have domain := SEAAtkinFiberInput.accepted_fiber_cells p ell input.cells shape.1 shape.2
  exact ⟨domain.2.1,domain.2.2.1⟩

end Cryptopals.SEAAtkinDegreeInput
