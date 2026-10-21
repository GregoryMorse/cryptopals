import SchoofPsi19MatrixIdentity
import PrattField

/-! Algebraic bridge from a full Ψ_19 group scan to the actual Frobenius
matrix invariants. `SchoofPsi19FullScan` supplies its computational premise. -/
namespace Cryptopals.SchoofPsi19FrobeniusConditional

open Matrix

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using Cryptopals.PrattField.published_field_prime_literal⟩
private instance : Fact (Nat.Prime 19) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 19) (AddSubgroup.torsionBy G 19) :=
  AddSubgroup.torsionBy.zmodModule

theorem trace_from_full_torsion_scan
    {K : Type*} [Field K] [DecidableEq K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (coordinates :
      (AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 19) ≃ₗ[ZMod 19]
          (Fin 2 → ZMod 19))
    (scan : ∀ point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 19,
      let f := Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) field (-95051) 11279326 19
      f (f point) + 17 • point = 8 • f point) :
    ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 19),
      (∀ point,
        coordinates
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            field (-95051) 11279326 19 point) =
          matrix *ᵥ coordinates point) ∧
        matrix.trace = 8 ∧ matrix.det = 17 := by
  let f := Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
    (K := K) field (-95051) 11279326 19
  let matrix : Matrix (Fin 2) (Fin 2) (ZMod 19) :=
    LinearMap.toMatrix'
      (coordinates.toLinearMap.comp (f.comp coordinates.symm.toLinearMap))
  have represents : ∀ point,
      coordinates (f point) = matrix *ᵥ coordinates point := by
    intro point
    unfold matrix
    rw [LinearMap.toMatrix'_mulVec]
    simp [f]
  have matrixEquation : matrix * matrix +
      (17 : ZMod 19) • (1 : Matrix (Fin 2) (Fin 2) (ZMod 19)) =
      (8 : ZMod 19) • matrix := by
    apply (Matrix.ext_iff_mulVec).2
    intro v
    let point := coordinates.symm v
    have hp : coordinates point = v := coordinates.apply_symm_apply v
    calc
      (matrix * matrix + (17 : ZMod 19) • (1 : Matrix (Fin 2) (Fin 2) (ZMod 19))) *ᵥ v =
          matrix *ᵥ (matrix *ᵥ v) + 17 • v := by
            simp [Matrix.add_mulVec, Matrix.mulVec_mulVec,
              Matrix.smul_mulVec, Matrix.one_mulVec]
            ext i
            simp [Pi.mul_apply]
      _ = matrix *ᵥ (matrix *ᵥ coordinates point) +
          17 • coordinates point := by rw [hp]
      _ = coordinates (f (f point)) + 17 • coordinates point := by
          rw [← represents point, ← represents (f point)]
      _ = coordinates (f (f point) + 17 • point) := by
          rw [map_add, map_nsmul]
      _ = coordinates (8 • f point) := by rw [scan point]
      _ = 8 • (matrix *ᵥ v) := by rw [map_nsmul, represents point, hp]
      _ = ((8 : ZMod 19) • matrix) *ᵥ v := by
          simp [Matrix.smul_mulVec]
          ext i
          simp [Pi.mul_apply]
  refine ⟨matrix, ?_, ?_⟩
  · simpa only [f] using represents
  · exact Cryptopals.SchoofPsi19MatrixIdentity.scan_matrix_trace
      matrix matrixEquation

end Cryptopals.SchoofPsi19FrobeniusConditional
