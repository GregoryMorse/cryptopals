import SchoofPsi19FullScan
import SchoofPsi19FrobeniusConditional

/-! The checked full 19-torsion scan determines Frobenius trace 8
    and determinant 17 over ZMod 19. -/
namespace Cryptopals.SchoofPsi19FrobeniusTrace

open Matrix

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using Cryptopals.PrattField.published_field_prime_literal⟩
private instance : Fact (Nat.Prime 19) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 19) (AddSubgroup.torsionBy G 19) :=
  AddSubgroup.torsionBy.zmodModule

theorem published_nineteen_torsion_matrix_trace
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 19) ≃ₗ[ZMod 19]
          (Fin 2 → ZMod 19),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 19),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 19 point) =
            matrix *ᵥ coordinates point) ∧
          matrix.trace = 8 ∧ matrix.det = 17 := by
  obtain ⟨coordinates⟩ :=
    Cryptopals.SchoofPsi19Frobenius.published_nineteen_torsion_rank_two
      (K := K)
  have scan :=
    Cryptopals.SchoofPsi19FullScan.published_nineteen_torsion_scan
      (K := K)
  obtain ⟨matrix, represents, trace, det⟩ :=
    Cryptopals.SchoofPsi19FrobeniusConditional.trace_from_full_torsion_scan
      coordinates scan
  exact ⟨coordinates, matrix, represents, trace, det⟩

end Cryptopals.SchoofPsi19FrobeniusTrace
