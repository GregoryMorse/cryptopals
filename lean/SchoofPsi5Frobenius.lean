import SchoofPsi5Count
import SchoofFrobeniusMatrix

/-! The actual five-torsion Frobenius matrix on the published curve. -/
namespace Cryptopals.SchoofPsi5Frobenius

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

theorem published_five_torsion_coordinates
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic] :
    Nonempty ((AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 5) ≃ₗ[ZMod 5]
      (Fin 2 → ZMod 5)) := by
  have ha : (algebraMap (ZMod field) K) (-95051 : ZMod field) =
      ((-95051 : ℤ) : K) :=
    by simpa only [Int.cast_neg, Int.cast_ofNat] using
      (map_intCast (algebraMap (ZMod field) K) (-95051 : ℤ))
  have hb : (algebraMap (ZMod field) K) (11279326 : ZMod field) =
      ((11279326 : ℤ) : K) :=
    by simpa only [Int.cast_ofNat] using
      (map_intCast (algebraMap (ZMod field) K) (11279326 : ℤ))
  have count : ({point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point |
        point ≠ 0 ∧ 5 • point = 0} : Set _).ncard = 24 := by
    have source : ({point : (Cryptopals.QuadraticTwistCount.shortCurve
        ((algebraMap (ZMod field) K) (-95051 : ZMod field))
        ((algebraMap (ZMod field) K) (11279326 : ZMod field))).Point |
          point ≠ 0 ∧ 5 • point = 0} : Set _).ncard = 24 :=
      Cryptopals.SchoofPsi5Count.published_five_torsion_card_twenty_four
        (K := K)
    rw [ha, hb] at source
    exact source
  have finite := Set.finite_of_ncard_ne_zero (by rw [count]; decide)
  exact Cryptopals.SchoofFrobeniusMatrix.torsion_coordinates_of_nonzero_count
    5 finite (by simpa using count)

theorem published_five_torsion_frobenius_matrix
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
        ∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 5 point) =
            matrix *ᵥ coordinates point := by
  obtain ⟨coordinates⟩ :=
    published_five_torsion_coordinates (K := K)
  let f := Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
    (K := K) field (-95051) 11279326 5
  let matrix : Matrix (Fin 2) (Fin 2) (ZMod 5) :=
    LinearMap.toMatrix'
      (coordinates.toLinearMap.comp (f.comp coordinates.symm.toLinearMap))
  refine ⟨coordinates, matrix, ?_⟩
  intro point
  unfold matrix
  rw [LinearMap.toMatrix'_mulVec]
  simp [f]

/-- Geometric Frobenius is injective on the actual twenty-five-point
    kernel, so its two-dimensional matrix has nonzero determinant. -/
theorem published_five_torsion_frobenius_det_nonzero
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
          matrix.det ≠ 0 := by
  obtain ⟨coordinates, matrix, represents⟩ :=
    published_five_torsion_frobenius_matrix (K := K)
  have injective : Function.Injective
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) field (-95051) 11279326 5) := by
    intro x y equal
    apply Subtype.ext
    apply Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_injective
      (K := K) (-95051) 11279326 field
    have underlying := congrArg
      (fun point : AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 5 =>
        (point : (Cryptopals.QuadraticTwistCount.shortCurve
          ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point)) equal
    simpa only [Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius_apply]
      using underlying
  refine ⟨coordinates, matrix, represents, ?_⟩
  exact Cryptopals.SchoofFrobeniusMatrix.determinant_nonzero_of_injective_representation
    5 coordinates
    (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
      (K := K) field (-95051) 11279326 5)
    injective matrix represents

end Cryptopals.SchoofPsi5Frobenius
