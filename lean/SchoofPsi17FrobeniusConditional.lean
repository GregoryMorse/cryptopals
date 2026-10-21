import SchoofPsi17MatrixIdentity
import PrattField

/-! Algebraic bridge from a full Ψ₁₇ group scan to the actual Frobenius
matrix invariants. `SchoofPsi17FullScan` supplies its computational premise. -/
namespace Cryptopals.SchoofPsi17FrobeniusConditional

open Matrix

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using Cryptopals.PrattField.published_field_prime_literal⟩
private instance : Fact (Nat.Prime 17) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 17) (AddSubgroup.torsionBy G 17) :=
  AddSubgroup.torsionBy.zmodModule

theorem trace_from_full_torsion_scan
    {K : Type*} [Field K] [DecidableEq K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (coordinates :
      (AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 17) ≃ₗ[ZMod 17]
          (Fin 2 → ZMod 17))
    (scan : ∀ point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 17,
      let f := Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) field (-95051) 11279326 17
      f (f point) + 10 • point = 13 • f point) :
    ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 17),
      (∀ point,
        coordinates
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            field (-95051) 11279326 17 point) =
          matrix *ᵥ coordinates point) ∧
        matrix.trace = 13 ∧ matrix.det = 10 := by
  let f := Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
    (K := K) field (-95051) 11279326 17
  let matrix : Matrix (Fin 2) (Fin 2) (ZMod 17) :=
    LinearMap.toMatrix'
      (coordinates.toLinearMap.comp (f.comp coordinates.symm.toLinearMap))
  have represents : ∀ point,
      coordinates (f point) = matrix *ᵥ coordinates point := by
    intro point
    unfold matrix
    rw [LinearMap.toMatrix'_mulVec]
    simp [f]
  have matrixEquation : matrix * matrix +
      (10 : ZMod 17) • (1 : Matrix (Fin 2) (Fin 2) (ZMod 17)) =
      (13 : ZMod 17) • matrix := by
    apply (Matrix.ext_iff_mulVec).2
    intro v
    let point := coordinates.symm v
    have hp : coordinates point = v := coordinates.apply_symm_apply v
    calc
      (matrix * matrix + (10 : ZMod 17) • (1 : Matrix (Fin 2) (Fin 2) (ZMod 17))) *ᵥ v =
          matrix *ᵥ (matrix *ᵥ v) + 10 • v := by
            simp [Matrix.add_mulVec, Matrix.mulVec_mulVec,
              Matrix.smul_mulVec, Matrix.one_mulVec]
            ext i
            simp [Pi.mul_apply]
      _ = matrix *ᵥ (matrix *ᵥ coordinates point) +
          10 • coordinates point := by rw [hp]
      _ = coordinates (f (f point)) + 10 • coordinates point := by
          rw [← represents point, ← represents (f point)]
      _ = coordinates (f (f point) + 10 • point) := by
          rw [map_add, map_nsmul]
      _ = coordinates (13 • f point) := by rw [scan point]
      _ = 13 • (matrix *ᵥ v) := by rw [map_nsmul, represents point, hp]
      _ = ((13 : ZMod 17) • matrix) *ᵥ v := by
          simp [Matrix.smul_mulVec]
          ext i
          simp [Pi.mul_apply]
  refine ⟨matrix, ?_, ?_⟩
  · simpa only [f] using represents
  · exact Cryptopals.SchoofPsi17MatrixIdentity.scan_matrix_trace
      matrix matrixEquation

end Cryptopals.SchoofPsi17FrobeniusConditional
