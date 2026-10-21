import SchoofPsi13MatrixIdentity
import PrattField

/-! The matrix conclusion from a genuine rank-two 13-torsion basis and
    a curve-group scan. Those geometric premises remain separate gates. -/
namespace Cryptopals.SchoofPsi13FrobeniusConditional

open Matrix

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩
private instance : Fact (Nat.Prime 13) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 13) (AddSubgroup.torsionBy G 13) :=
  AddSubgroup.torsionBy.zmodModule

theorem trace_from_full_torsion_scan
    {K : Type*} [Field K] [DecidableEq K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (coordinates :
      (AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 13) ≃ₗ[ZMod 13]
          (Fin 2 → ZMod 13))
    (scan : ∀ point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 13,
      let f := Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) field (-95051) 11279326 13
      f (f point) + f point = point) :
    ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 13),
      (∀ point,
        coordinates
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            field (-95051) 11279326 13 point) =
          matrix *ᵥ coordinates point) ∧
        matrix.trace = 12 ∧ matrix.det = 12 := by
  let f := Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
    (K := K) field (-95051) 11279326 13
  let matrix : Matrix (Fin 2) (Fin 2) (ZMod 13) :=
    LinearMap.toMatrix'
      (coordinates.toLinearMap.comp (f.comp coordinates.symm.toLinearMap))
  have represents : ∀ point,
      coordinates (f point) = matrix *ᵥ coordinates point := by
    intro point
    unfold matrix
    rw [LinearMap.toMatrix'_mulVec]
    simp [f]
  have matrixEquation : matrix * matrix + matrix = 1 := by
    apply (Matrix.ext_iff_mulVec).2
    intro v
    let point := coordinates.symm v
    have hp : coordinates point = v :=
      coordinates.apply_symm_apply v
    calc
      (matrix * matrix + matrix) *ᵥ v =
          matrix *ᵥ (matrix *ᵥ v) + matrix *ᵥ v := by
            rw [Matrix.add_mulVec, Matrix.mulVec_mulVec]
      _ = matrix *ᵥ (matrix *ᵥ coordinates point) +
          matrix *ᵥ coordinates point := by rw [hp]
      _ = matrix *ᵥ coordinates (f point) +
          matrix *ᵥ coordinates point := by rw [represents point]
      _ = coordinates (f (f point)) + coordinates (f point) := by
          rw [represents (f point), represents point]
      _ = coordinates (f (f point) + f point) := by rw [map_add]
      _ = coordinates point := by rw [scan point]
      _ = v := hp
      _ = (1 : Matrix (Fin 2) (Fin 2) (ZMod 13)) *ᵥ v := by
          rw [Matrix.one_mulVec]
  refine ⟨matrix, ?_, ?_⟩
  · simpa only [f] using represents
  · exact Cryptopals.SchoofPsi13MatrixIdentity.scan_matrix_trace
      matrix matrixEquation

end Cryptopals.SchoofPsi13FrobeniusConditional
