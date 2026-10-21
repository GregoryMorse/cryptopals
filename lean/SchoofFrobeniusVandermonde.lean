import SchoofPsi3DiscriminantResidue
import Mathlib.LinearAlgebra.Vandermonde

/-! A Frobenius permutation of the four roots acts on their Vandermonde
    determinant through the sign of the permutation. This is the algebraic
    permutation-sign ingredient of the three-torsion Schoof residue. -/
namespace Cryptopals.SchoofFrobeniusVandermonde

open Matrix

theorem vandermonde_pow_eq_map
    {K : Type*} [CommRing K] (p : ℕ) [Fact p.Prime] [CharP K p]
    (roots : Fin 4 → K) :
    vandermonde (fun i => roots i ^ p) =
      (vandermonde roots).map (frobenius K p) := by
  ext i j
  simp only [vandermonde_apply, Matrix.map_apply, frobenius_def]
  rw [← pow_mul, ← pow_mul, mul_comm]

theorem frobenius_root_permutation_det
    {K : Type*} [CommRing K] (p : ℕ) [Fact p.Prime] [CharP K p]
    (roots : Fin 4 → K) (σ : Equiv.Perm (Fin 4))
    (permutes : ∀ i, roots (σ i) = roots i ^ p) :
    (vandermonde roots).det ^ p =
      (σ.sign : K) * (vandermonde roots).det := by
  have hmap := congrArg Matrix.det (vandermonde_pow_eq_map p roots)
  have hperm : vandermonde (fun i => roots (σ i)) =
      (vandermonde roots).submatrix σ id := by
    ext i j
    rfl
  calc
    (vandermonde roots).det ^ p =
        (frobenius K p) (vandermonde roots).det := rfl
    _ = ((vandermonde roots).map (frobenius K p)).det :=
      RingHom.map_det (frobenius K p) (vandermonde roots)
    _ = (vandermonde (fun i => roots i ^ p)).det := hmap.symm
    _ = (vandermonde (fun i => roots (σ i))).det := by
      congr 1
      ext i j
      simp only [vandermonde_apply, permutes]
    _ = (σ.sign : K) * (vandermonde roots).det := by
      rw [hperm, Matrix.det_permute]

end Cryptopals.SchoofFrobeniusVandermonde
