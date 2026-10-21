import SchoofPsi11MatrixIdentity
import SchoofPsi11GeometricScan
import SchoofPsi11Count

/-! Genuine rank-two eleven-torsion coordinates and their certified
    Frobenius action. Scalar exceptional cases remain explicit. -/
namespace Cryptopals.SchoofPsi11Frobenius

open Matrix

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩
private instance : Fact (Nat.Prime 11) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 11) (AddSubgroup.torsionBy G 11) :=
  AddSubgroup.torsionBy.zmodModule

theorem published_eleven_torsion_rank_two
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    Nonempty ((AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 11) ≃ₗ[ZMod 11]
      (Fin 2 → ZMod 11)) := by
  have count := Cryptopals.SchoofPsi11Count.published_eleven_torsion_card
    (K := K)
  have finite : ({point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point |
      point ≠ 0 ∧ 11 • point = 0} : Set _).Finite :=
    Set.finite_of_ncard_ne_zero (by rw [count]; decide)
  exact Cryptopals.SchoofFrobeniusMatrix.torsion_coordinates_of_nonzero_count
    11 finite (by simpa using count)

theorem published_eleven_torsion_matrix_cases
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 11) ≃ₗ[ZMod 11]
          (Fin 2 → ZMod 11),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 11),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 11 point) =
            matrix *ᵥ coordinates point) ∧
          ((matrix.trace = 3 ∧ matrix.det = 7) ∨
            matrix = (4 : ZMod 11) • 1 ∨
            matrix = (10 : ZMod 11) • 1) := by
  obtain ⟨coordinates⟩ := published_eleven_torsion_rank_two (K := K)
  let f := Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
    (K := K) field (-95051) 11279326 11
  let matrix : Matrix (Fin 2) (Fin 2) (ZMod 11) :=
    LinearMap.toMatrix'
      (coordinates.toLinearMap.comp (f.comp coordinates.symm.toLinearMap))
  have represents : ∀ point,
      coordinates (f point) = matrix *ᵥ coordinates point := by
    intro point
    unfold matrix
    rw [LinearMap.toMatrix'_mulVec]
    simp [f]
  have scan :=
    Cryptopals.SchoofPsi11GeometricScan.published_eleven_torsion_scan
      (K := K)
  have matrixEquation : matrix * matrix + (7 : ZMod 11) • 1 =
      (3 : ZMod 11) • matrix := by
    apply (Matrix.ext_iff_mulVec).2
    intro v
    let point := coordinates.symm v
    have hp : coordinates point = v :=
      coordinates.apply_symm_apply v
    calc
      (matrix * matrix + (7 : ZMod 11) • 1) *ᵥ v =
          matrix *ᵥ (matrix *ᵥ v) + (7 : ZMod 11) • v := by
            rw [Matrix.add_mulVec, Matrix.smul_mulVec,
              Matrix.one_mulVec, Matrix.mulVec_mulVec]
      _ = matrix *ᵥ (matrix *ᵥ coordinates point) +
          (7 : ZMod 11) • coordinates point := by rw [hp]
      _ = matrix *ᵥ coordinates (f point) +
          (7 : ZMod 11) • coordinates point := by rw [represents point]
      _ = coordinates (f (f point)) +
          (7 : ZMod 11) • coordinates point := by rw [represents (f point)]
      _ = coordinates (f (f point) + 7 • point) := by
          rw [map_add, map_nsmul]
          ext i
          simp
      _ = coordinates (3 • f point) := by rw [scan point]
      _ = (3 : ZMod 11) • (matrix *ᵥ v) := by
          rw [map_nsmul, represents point, hp]
          ext i
          simp
      _ = ((3 : ZMod 11) • matrix) *ᵥ v := by
          rw [Matrix.smul_mulVec]
  refine ⟨coordinates, matrix, ?_, ?_⟩
  · simpa only [f] using represents
  · exact Cryptopals.SchoofPsi11MatrixIdentity.scan_three_matrix_cases
      matrix matrixEquation

end Cryptopals.SchoofPsi11Frobenius
