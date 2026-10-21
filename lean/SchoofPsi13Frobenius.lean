import SchoofPsi13FullScan
import SchoofPsi13FrobeniusConditional

/-! The complete published 13-torsion count yields a rank-two module;
    the checked full-subgroup scan determines the Frobenius trace. -/
namespace Cryptopals.SchoofPsi13Frobenius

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

theorem published_thirteen_torsion_rank_two
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    Nonempty ((AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 13) ≃ₗ[ZMod 13]
      (Fin 2 → ZMod 13)) := by
  have count :=
    Cryptopals.SchoofPsi13TorsionCount.published_thirteen_torsion_card
      (K := K)
  have finite : ({point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point |
      point ≠ 0 ∧ 13 • point = 0} : Set _).Finite :=
    Set.finite_of_ncard_ne_zero (by rw [count]; decide)
  exact Cryptopals.SchoofFrobeniusMatrix.torsion_coordinates_of_nonzero_count
    13 finite (by simpa using count)

theorem published_thirteen_torsion_matrix_trace
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 13) ≃ₗ[ZMod 13]
          (Fin 2 → ZMod 13),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 13),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 13 point) =
            matrix *ᵥ coordinates point) ∧
          matrix.trace = 12 ∧ matrix.det = 12 := by
  obtain ⟨coordinates⟩ := published_thirteen_torsion_rank_two (K := K)
  have scan :=
    Cryptopals.SchoofPsi13FullScan.published_thirteen_torsion_scan
      (K := K)
  obtain ⟨matrix, represents, trace, det⟩ :=
    Cryptopals.SchoofPsi13FrobeniusConditional.trace_from_full_torsion_scan
      coordinates scan
  exact ⟨coordinates, matrix, represents, trace, det⟩

end Cryptopals.SchoofPsi13Frobenius
