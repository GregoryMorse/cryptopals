import SchoofPsi17FullScan
import SchoofPsi17FrobeniusConditional

/-! The checked full 17-torsion scan determines Frobenius trace 13
    and determinant 10 over ZMod 17. -/
namespace Cryptopals.SchoofPsi17FrobeniusTrace

open Matrix

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using Cryptopals.PrattField.published_field_prime_literal⟩
private instance : Fact (Nat.Prime 17) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 17) (AddSubgroup.torsionBy G 17) :=
  AddSubgroup.torsionBy.zmodModule

theorem published_seventeen_torsion_matrix_trace
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 17) ≃ₗ[ZMod 17]
          (Fin 2 → ZMod 17),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 17),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 17 point) =
            matrix *ᵥ coordinates point) ∧
          matrix.trace = 13 ∧ matrix.det = 10 := by
  obtain ⟨coordinates⟩ :=
    Cryptopals.SchoofPsi17Frobenius.published_seventeen_torsion_rank_two
      (K := K)
  have scan :=
    Cryptopals.SchoofPsi17FullScan.published_seventeen_torsion_scan
      (K := K)
  obtain ⟨matrix, represents, trace, det⟩ :=
    Cryptopals.SchoofPsi17FrobeniusConditional.trace_from_full_torsion_scan
      coordinates scan
  exact ⟨coordinates, matrix, represents, trace, det⟩

end Cryptopals.SchoofPsi17FrobeniusTrace
