import SchoofPsi7Published
import SchoofFrobeniusMatrix
import SchoofPsi7MatrixIdentity
import SchoofPsi7GeometricScan

/-! The Frobenius action on the published curve's actual seven-torsion. -/
namespace Cryptopals.SchoofPsi7Frobenius

open Matrix

private abbrev field : ℕ := 233970423115425145524320034830162017933

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

private instance : Fact (Nat.Prime 7) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 7) (AddSubgroup.torsionBy G 7) :=
  AddSubgroup.torsionBy.zmodModule

/-- The published curve's rank-two seven-torsion basis represents geometric
    Frobenius by an actual two-by-two matrix over `ZMod 7`. -/
theorem published_seven_torsion_frobenius_matrix
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 7) ≃ₗ[ZMod 7]
          (Fin 2 → ZMod 7),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 7),
        ∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 7 point) =
            matrix *ᵥ coordinates point := by
  obtain ⟨coordinates⟩ :=
    Cryptopals.SchoofPsi7Published.published_seven_torsion_rank_two (K := K)
  let f := Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
    (K := K) field (-95051) 11279326 7
  let matrix : Matrix (Fin 2) (Fin 2) (ZMod 7) :=
    LinearMap.toMatrix'
      (coordinates.toLinearMap.comp (f.comp coordinates.symm.toLinearMap))
  refine ⟨coordinates, matrix, ?_⟩
  intro point
  unfold matrix
  rw [LinearMap.toMatrix'_mulVec]
  simp [f]

/-- Frobenius is injective on the published curve's 49-point kernel, hence
    its matrix has nonzero determinant modulo seven. -/
theorem published_seven_torsion_frobenius_det_nonzero
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 7) ≃ₗ[ZMod 7]
          (Fin 2 → ZMod 7),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 7),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 7 point) =
            matrix *ᵥ coordinates point) ∧
          matrix.det ≠ 0 := by
  obtain ⟨coordinates, matrix, represents⟩ :=
    published_seven_torsion_frobenius_matrix (K := K)
  have injective : Function.Injective
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) field (-95051) 11279326 7) := by
    intro x y equal
    apply Subtype.ext
    apply Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_injective
      (K := K) (-95051) 11279326 field
    have underlying := congrArg
      (fun point : AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 7 =>
        (point : (Cryptopals.QuadraticTwistCount.shortCurve
          ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point)) equal
    simpa only [Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius_apply]
      using underlying
  refine ⟨coordinates, matrix, represents, ?_⟩
  exact Cryptopals.SchoofFrobeniusMatrix.determinant_nonzero_of_injective_representation
    7 coordinates
    (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
      (K := K) field (-95051) 11279326 7)
    injective matrix represents

/-- Cayley--Hamilton now applies to the *actual* geometric Frobenius on
    the published curve's seven-torsion. Its coefficients are the trace and
    determinant of the constructed matrix, with no geometric invariant
    imported as an assumption. -/
theorem published_seven_torsion_characteristic_equation
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 7) ≃ₗ[ZMod 7]
          (Fin 2 → ZMod 7),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 7),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 7 point) =
            matrix *ᵥ coordinates point) ∧
        matrix.det ≠ 0 ∧
        ∀ point,
          let frobenius :=
            Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              (K := K) field (-95051) 11279326 7
          frobenius (frobenius point) + matrix.det.val • point =
            matrix.trace.val • frobenius point := by
  obtain ⟨coordinates, matrix, represents, determinantNonzero⟩ :=
    published_seven_torsion_frobenius_det_nonzero (K := K)
  refine ⟨coordinates, matrix, represents, determinantNonzero, ?_⟩
  intro point
  exact Cryptopals.SchoofFrobeniusMatrix.trace_scan_of_rank_two_representation
    7 matrix.det.val matrix.trace.val coordinates
    (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
      (K := K) field (-95051) 11279326 7)
    matrix represents
    (ZMod.natCast_zmod_val matrix.det).symm
    (ZMod.natCast_zmod_val matrix.trace).symm point

/-- The matrix implication of the seven-torsion scan. The concrete scan
    premise is discharged below by the checked geometric certificate. -/
theorem published_seven_torsion_invariants_of_scan_four
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (scan : ∀ point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 7,
      let frobenius :=
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) field (-95051) 11279326 7
      frobenius (frobenius point) + point = 4 • frobenius point) :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 7) ≃ₗ[ZMod 7]
          (Fin 2 → ZMod 7),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 7),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 7 point) =
            matrix *ᵥ coordinates point) ∧
        matrix.trace = 4 ∧ matrix.det = (field : ZMod 7) := by
  obtain ⟨coordinates, matrix, represents⟩ :=
    published_seven_torsion_frobenius_matrix (K := K)
  have invariants :=
    Cryptopals.SchoofPsi7MatrixIdentity.invariants_of_scan_four_action
      coordinates
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) field (-95051) 11279326 7)
      matrix represents scan
  refine ⟨coordinates, matrix, represents, invariants.1, ?_⟩
  have fieldModSeven : (field : ZMod 7) = 1 := by decide
  rw [fieldModSeven]
  exact invariants.2

/-- The published seventh-division scan certifies the actual geometric
    Frobenius matrix, without a scan premise. -/
theorem published_seven_torsion_invariants
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 7) ≃ₗ[ZMod 7]
          (Fin 2 → ZMod 7),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 7),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 7 point) =
            matrix *ᵥ coordinates point) ∧
        matrix.trace = 4 ∧ matrix.det = (field : ZMod 7) := by
  exact published_seven_torsion_invariants_of_scan_four (K := K)
    Cryptopals.SchoofPsi7GeometricScan.published_seven_torsion_scan

end Cryptopals.SchoofPsi7Frobenius
