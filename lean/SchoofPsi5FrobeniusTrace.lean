import SchoofPsi5Frobenius
import SchoofPsi5MatrixIdentity
import SchoofPsi5SquarePoint

/-! The last computational gate for the published curve's auxiliary
    prime five: its actual Frobenius-square action on all five-torsion. -/
namespace Cryptopals.SchoofPsi5FrobeniusTrace

open Matrix

private abbrev field : ℕ := 233970423115425145524320034830162017933

private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

private instance : Fact (Nat.Prime 5) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 5) (AddSubgroup.torsionBy G 5) :=
  AddSubgroup.torsionBy.zmodModule

/-- Once the exact source-array Frobenius-square computation is checked
    on the geometric five-torsion kernel, the published curve's actual
    Frobenius matrix has trace zero and determinant `p mod 5 = 3`.
    No matrix-invariant premise is imported from the host result. -/
theorem published_trace_det_of_frobenius_square
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (square : ∀ point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 5,
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        field (-95051) 11279326 5)
        ((Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          field (-95051) 11279326 5) point) = 2 • point) :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 5) ≃ₗ[ZMod 5]
          (Fin 2 → ZMod 5),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 5),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 5 point) =
            matrix *ᵥ coordinates point) ∧
        matrix.trace = 0 ∧
        matrix.det = (field : ZMod 5) := by
  obtain ⟨coordinates, matrix, represents⟩ :=
    Cryptopals.SchoofPsi5Frobenius.published_five_torsion_frobenius_matrix
      (K := K)
  have invariants :=
    Cryptopals.SchoofPsi5MatrixIdentity.invariants_of_square_two_action
      coordinates
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) field (-95051) 11279326 5)
      matrix represents square
  refine ⟨coordinates, matrix, represents, invariants.1, ?_⟩
  have fieldModFive : (field : ZMod 5) = 3 := by decide
  rw [fieldModFive]
  exact invariants.2

/-- Unconditional trace and determinant of the actual coordinate-power
    Frobenius on the published curve's geometric five-torsion. The
    source-array ladders, evaluated quotient identities, and group law
    discharge the formerly explicit square-action premise. -/
theorem published_five_torsion_trace_det
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 5) ≃ₗ[ZMod 5]
          (Fin 2 → ZMod 5),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 5),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 5 point) =
            matrix *ᵥ coordinates point) ∧
        matrix.trace = 0 ∧
        matrix.det = (field : ZMod 5) := by
  exact published_trace_det_of_frobenius_square
    (K := K)
    (fun point =>
      Cryptopals.SchoofPsi5SquarePoint.frobenius_square_on_published_five_torsion
        point)

end Cryptopals.SchoofPsi5FrobeniusTrace
