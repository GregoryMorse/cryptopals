import SchoofPsi17TorsionCount
import SchoofFrobeniusMatrix

/-! The complete published 17-torsion count yields a rank-two module.
    Coordinate-power Frobenius has an invertible representing matrix;
    its trace and determinant values require separate certificates. -/
namespace Cryptopals.SchoofPsi17Frobenius

open Matrix

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩
private instance : Fact (Nat.Prime 17) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 17) (AddSubgroup.torsionBy G 17) :=
  AddSubgroup.torsionBy.zmodModule

theorem published_seventeen_torsion_rank_two
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    Nonempty ((AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 17) ≃ₗ[ZMod 17]
      (Fin 2 → ZMod 17)) := by
  have count :=
    Cryptopals.SchoofPsi17TorsionCount.published_seventeen_torsion_card
      (K := K)
  have finite : ({point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point |
      point ≠ 0 ∧ 17 • point = 0} : Set _).Finite :=
    Set.finite_of_ncard_ne_zero (by rw [count]; decide)
  exact Cryptopals.SchoofFrobeniusMatrix.torsion_coordinates_of_nonzero_count
    17 finite (by simpa using count)

theorem published_seventeen_torsion_frobenius_matrix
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
          matrix.det ≠ 0 := by
  obtain ⟨coordinates⟩ := published_seventeen_torsion_rank_two (K := K)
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
  have injective : Function.Injective f := by
    intro left right equal
    apply Subtype.ext
    have baseEqual := congrArg Subtype.val equal
    change Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
        (K := K) (-95051) 11279326 field left =
      Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
        (K := K) (-95051) 11279326 field right at baseEqual
    exact Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_injective
      (K := K) (-95051) 11279326 field baseEqual
  refine ⟨coordinates, matrix, ?_, ?_⟩
  · simpa only [f] using represents
  · exact Cryptopals.SchoofFrobeniusMatrix.determinant_nonzero_of_injective_representation
      17 coordinates f injective matrix represents

end Cryptopals.SchoofPsi17Frobenius
