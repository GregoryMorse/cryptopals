import BiasedECDSALatticeWitness
import Mathlib.LinearAlgebra.Span.Defs
import Mathlib.Algebra.Module.Submodule.Basic
import Mathlib.Algebra.BigOperators.Pi

set_option autoImplicit false

/-! The exact integer row lattice behind the signed source combination.
The two extra coordinates are kept as separate sentinels so their signs and
scales cannot disappear in an informal vector embedding. -/
namespace Cryptopals.BiasedSourceLattice62

abbrev Vector (n : Nat) := (Fin n → Int) × Int × Int

private theorem first_sum {ι : Type*} {n : Nat} (s : Finset ι) (f : ι → Vector n) :
    (s.sum f).1 = s.sum (fun i => (f i).1) := by
  classical
  induction s using Finset.induction_on with
  | empty => simp
  | @insert i s absent ih => simp [Finset.sum_insert absent, ih]

private theorem middle_sum {ι : Type*} {n : Nat} (s : Finset ι) (f : ι → Vector n) :
    (s.sum f).2.1 = s.sum (fun i => (f i).2.1) := by
  classical
  induction s using Finset.induction_on with
  | empty => simp
  | @insert i s absent ih => simp [Finset.sum_insert absent, ih]

private theorem last_sum {ι : Type*} {n : Nat} (s : Finset ι) (f : ι → Vector n) :
    (s.sum f).2.2 = s.sum (fun i => (f i).2.2) := by
  classical
  induction s using Finset.induction_on with
  | empty => simp
  | @insert i s absent ih => simp [Finset.sum_insert absent, ih]

def diagonal {n : Nat} (scale q : Int) (row : Fin n) : Vector n :=
  (fun column => if column = row then q * scale else 0, 0, 0)

def slope {n : Nat} (scale : Int) (t : Fin n → Int) : Vector n :=
  (fun column => t column * scale, 1, 0)

def offset {n : Nat} (scale q : Int) (u : Fin n → Int) : Vector n :=
  (fun column => u column * scale, 0, q)

def lattice {n : Nat} (scale q : Int) (t u : Fin n → Int) : Submodule ℤ (Vector n) :=
  Submodule.span ℤ
    (Set.range (diagonal scale q) ∪ {slope scale t, offset scale q u})

theorem diagonal_mem {n : Nat} (scale q : Int) (t u : Fin n → Int) (row : Fin n) :
    diagonal scale q row ∈ lattice scale q t u := by
  apply Submodule.subset_span
  exact Or.inl ⟨row, rfl⟩

theorem slope_mem {n : Nat} (scale q : Int) (t u : Fin n → Int) :
    slope scale t ∈ lattice scale q t u := by
  apply Submodule.subset_span
  exact Or.inr (by simp)

theorem offset_mem {n : Nat} (scale q : Int) (t u : Fin n → Int) :
    offset scale q u ∈ lattice scale q t u := by
  apply Submodule.subset_span
  exact Or.inr (by simp)

theorem exact_combination {n : Nat} (scale q d : Int)
    (m t u : Fin n → Int) :
    (∑ row, m row • diagonal scale q row) + (-d) • slope scale t + offset scale q u =
      BiasedECDSALatticeWitness.sourceCombination scale q d m t u := by
  apply Prod.ext
  · funext column
    simp [first_sum, diagonal, slope, offset,
      BiasedECDSALatticeWitness.sourceCombination, Finset.sum_apply]
    have cast_eval (z : Int) : (z : Fin n → Int) column = z := rfl
    simp only [cast_eval]
  · apply Prod.ext
    · simp [middle_sum, diagonal, slope, offset,
        BiasedECDSALatticeWitness.sourceCombination]
    · simp [last_sum, diagonal, slope, offset,
        BiasedECDSALatticeWitness.sourceCombination]

theorem source_combination_mem {n : Nat} (scale q d : Int)
    (m t u : Fin n → Int) :
    BiasedECDSALatticeWitness.sourceCombination scale q d m t u ∈
      lattice scale q t u := by
  rw [← exact_combination]
  have diagonals : (∑ row, m row • diagonal scale q row) ∈ lattice scale q t u := by
    exact (lattice scale q t u).sum_smul_mem m
      (fun row _ => diagonal_mem scale q t u row)
  have sloped : (-d) • slope scale t ∈ lattice scale q t u :=
    (lattice scale q t u).smul_mem (-d) (slope_mem scale q t u)
  exact (lattice scale q t u).add_mem
    ((lattice scale q t u).add_mem diagonals sloped)
    (offset_mem scale q t u)

theorem signed_bias_vector_mem {n : Nat} (scale q d : Int)
    (m t u bias : Fin n → Int)
    (equations : ∀ i, d * t i = u i + bias i + m i * q) :
    (fun i => -(bias i * scale), -d, q) ∈ lattice scale q t u := by
  rw [← BiasedECDSALatticeWitness.source_combination_is_bias_vector
    scale q d m t u bias equations]
  exact source_combination_mem scale q d m t u

end Cryptopals.BiasedSourceLattice62
