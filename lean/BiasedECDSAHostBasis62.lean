import ConcreteBiasedECDSA62
import Mathlib.Algebra.BigOperators.Group.Finset.Basic

/-! The literal 22-row Challenge 62 basis has twenty q-scaled diagonal
rows, followed by the t and u rows. This models the host's row construction
before any LLL update; it does not assume that LLL returns a particular row. -/
namespace Cryptopals.BiasedECDSAHostBasis62

def diagonalCell {n : Nat} (q scale : Int) (row column : Fin n) : Int :=
  if row = column then q * scale else 0

def combinedTop {n : Nat} (q scale d : Int)
    (m t u : Fin n → Int) (column : Fin n) : Int :=
  (∑ row : Fin n, m row * diagonalCell q scale row column) +
    (-d) * (t column * scale) + u column * scale

def hostBasisCombination {n : Nat} (q scale d : Int)
    (m t u : Fin n → Int) : (Fin n → Int) × Int × Int :=
  (combinedTop q scale d m t u, -d, q)

theorem diagonal_sum {n : Nat} (q scale : Int)
    (m : Fin n → Int) (column : Fin n) :
    (∑ row : Fin n, m row * diagonalCell q scale row column) =
      m column * (q * scale) := by
  simp [diagonalCell, mul_ite]

theorem host_basis_combination_eq_source {n : Nat} (q scale d : Int)
    (m t u : Fin n → Int) :
    hostBasisCombination q scale d m t u =
      BiasedECDSALatticeWitness.sourceCombination scale q d m t u := by
  apply Prod.ext
  · funext column
    simp only [hostBasisCombination, combinedTop,
      BiasedECDSALatticeWitness.sourceCombination]
    rw [diagonal_sum]
  · rfl

theorem published_twenty_row_witness :
    hostBasisCombination
        ConcreteBiasedECDSA62.q ConcreteBiasedECDSA62.scale
        ConcreteBiasedECDSA62.d ConcreteBiasedECDSA62.m
        ConcreteBiasedECDSA62.t ConcreteBiasedECDSA62.u =
      (fun i => -(ConcreteBiasedECDSA62.bias i * ConcreteBiasedECDSA62.scale),
        -ConcreteBiasedECDSA62.d, ConcreteBiasedECDSA62.q) := by
  rw [host_basis_combination_eq_source]
  exact ConcreteBiasedECDSA62.exact_lattice_witness

end Cryptopals.BiasedECDSAHostBasis62
