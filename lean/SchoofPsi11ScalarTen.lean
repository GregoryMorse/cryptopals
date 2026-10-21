import SchoofPsi11Frobenius
import SchoofPsi11ScalarTenWitness

/-! Exclude scalar Frobenius 10I on the genuine eleven-torsion. -/
namespace Cryptopals.SchoofPsi11ScalarTen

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

theorem matrix_ne_scalar_ten
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).IsElliptic]
    (coordinates :
      (AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 11) ≃ₗ[ZMod 11]
        (Fin 2 → ZMod 11))
    (matrix : Matrix (Fin 2) (Fin 2) (ZMod 11))
    (represents : ∀ point,
      coordinates
        (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          field (-95051) 11279326 11 point) =
        matrix *ᵥ coordinates point) :
    matrix ≠ (10 : ZMod 11) • 1 := by
  intro scalar
  obtain ⟨point, killed, moved⟩ :=
    Cryptopals.SchoofPsi11ScalarTenWitness.exists_eleven_torsion_point_moved_x
      (K := K)
  let torsion : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).Point 11 :=
    ⟨point, AddSubgroup.torsionBy.nsmul_iff.mpr killed⟩
  let frobenius :=
    Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
      (K := K) field (-95051) 11279326 11
  have tenNeg : (10 : ZMod 11) = -1 := by decide
  have coordinatesEqual : coordinates (frobenius torsion) =
      coordinates (-torsion) := by
    rw [represents torsion, scalar, Matrix.smul_mulVec,
      Matrix.one_mulVec, ← map_smul, tenNeg]
    simp
  have torsionEqual : frobenius torsion = -torsion :=
    coordinates.injective coordinatesEqual
  have pointEqual := congrArg Subtype.val torsionEqual
  have xEqual := congrArg
    (Cryptopals.SchoofTorsionFibers.xCoord
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)) pointEqual
  change Cryptopals.SchoofTorsionFibers.xCoord
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)
      (Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
        (K := K) (-95051) 11279326 field point) =
    Cryptopals.SchoofTorsionFibers.xCoord
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) (-point) at xEqual
  rw [Cryptopals.SchoofTorsionFibers.xCoord_neg] at xEqual
  exact moved xEqual

theorem published_matrix_cases_without_ten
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
            matrix = (4 : ZMod 11) • 1) := by
  obtain ⟨coordinates, matrix, represents, cases⟩ :=
    Cryptopals.SchoofPsi11Frobenius.published_eleven_torsion_matrix_cases
      (K := K)
  refine ⟨coordinates, matrix, represents, ?_⟩
  rcases cases with good | four | ten
  · exact Or.inl good
  · exact Or.inr four
  · exact False.elim (matrix_ne_scalar_ten coordinates matrix represents ten)

end Cryptopals.SchoofPsi11ScalarTen
