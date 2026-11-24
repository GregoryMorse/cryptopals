import BiasedLatticeRowOperations62
import Mathlib.Data.Fin.Tuple.Basic
import Mathlib.Algebra.Module.LinearMap.Defs
import Mathlib.Logic.Equiv.Fin.Basic

set_option autoImplicit false

/-! The product-coordinate source lattice is transported into the precise
`Fin (n + 2) → Int` format used by the integer LLL recurrence. -/
namespace Cryptopals.BiasedFlatEmbedding62

open BiasedSourceLattice62 (Vector)

def flatten {n : Nat} (vector : Vector n) : Fin (n + 2) → Int :=
  Fin.append vector.1
    (fun index : Fin 2 => if index = 0 then vector.2.1 else vector.2.2)

def flattenHom {n : Nat} : Vector n →+ (Fin (n + 2) → Int) where
  toFun := flatten
  map_zero' := by
    funext index
    induction index using Fin.addCases
    · simp [flatten]
    · simp [flatten]
  map_add' := by
    intro left right
    funext index
    induction index using Fin.addCases
    · simp [flatten]
    · next row =>
        by_cases first : row = 0 <;> simp [flatten, first]

def flattenLinear {n : Nat} : Vector n →ₗ[ℤ] (Fin (n + 2) → Int) :=
  flattenHom.toIntLinearMap

def rowBasis {n : Nat} (scale q : Int) (t u : Fin n → Int) :
    Fin (n + 2) → Fin (n + 2) → Int :=
  fun index => flatten (BiasedLatticeRowOperations62.basis scale q t u
    ((finSumFinEquiv : Fin n ⊕ Fin 2 ≃ Fin (n + 2)).symm index))

theorem range_flat_basis {n : Nat} (scale q : Int) (t u : Fin n → Int) :
    Set.range (rowBasis scale q t u) =
      flattenLinear '' Set.range (BiasedLatticeRowOperations62.basis scale q t u) := by
  ext vector
  constructor
  · rintro ⟨index, rfl⟩
    exact ⟨_, ⟨_, rfl⟩, rfl⟩
  · rintro ⟨_, ⟨index, rfl⟩, rfl⟩
    exact ⟨(finSumFinEquiv : Fin n ⊕ Fin 2 ≃ Fin (n + 2)) index,
      by simp [rowBasis, flattenLinear, flattenHom]⟩

theorem mapped_lattice {n : Nat} (scale q : Int) (t u : Fin n → Int) :
    (BiasedSourceLattice62.lattice scale q t u).map flattenLinear =
      IntegerLatticeRowOperations.lattice (rowBasis scale q t u) := by
  rw [← BiasedLatticeRowOperations62.basis_lattice]
  simp only [IntegerLatticeRowOperations.lattice, Submodule.map_span]
  rw [range_flat_basis]

theorem flattened_signed_mem {n : Nat} (scale q d : Int)
    (m t u bias : Fin n → Int)
    (equations : ∀ i, d * t i = u i + bias i + m i * q) :
    flattenLinear (fun i => -(bias i * scale), -d, q) ∈
      IntegerLatticeRowOperations.lattice (rowBasis scale q t u) := by
  rw [← mapped_lattice]
  exact Submodule.mem_map_of_mem
    (BiasedSourceLattice62.signed_bias_vector_mem scale q d m t u bias equations)

end Cryptopals.BiasedFlatEmbedding62
