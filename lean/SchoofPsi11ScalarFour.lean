import SchoofPsi11ScalarTen
import SchoofPsi11RationalRoot

/-! A checked rational Ψ₁₁ root excludes scalar Frobenius 4I.
    This completes trace residue 3 modulo 11 without using a
    precomputed elliptic-curve order. -/
namespace Cryptopals.SchoofPsi11ScalarFour

open Matrix
open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩
private instance : Fact (Nat.Prime 11) := ⟨by decide⟩

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 11) (AddSubgroup.torsionBy G 11) :=
  AddSubgroup.torsionBy.zmodModule

private theorem nsmul_nonzero_of_eleven_torsion
    {G : Type*} [AddCommGroup G] (point : G)
    (nonzero : point ≠ 0) (killed : 11 • point = 0)
    (n : ℕ) (coprime : Nat.Coprime n 11) :
    n • point ≠ 0 := by
  intro vanishes
  have divisor : addOrderOf point ∣ Nat.gcd n 11 :=
    Nat.dvd_gcd (addOrderOf_dvd_of_nsmul_eq_zero vanishes)
      (addOrderOf_dvd_of_nsmul_eq_zero killed)
  have dividesOne : addOrderOf point ∣ 1 := by
    simpa [coprime] using divisor
  have orderOne : addOrderOf point = 1 := Nat.dvd_one.mp dividesOne
  have zero : point = 0 := by
    have h := addOrderOf_nsmul_eq_zero point
    rwa [orderOne, one_nsmul] at h
  exact nonzero zero

theorem fourfold_x_ne_self
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (nonzero : point ≠ 0) (killed : 11 • point = 0) :
    xCoord a b (4 • point) ≠ xCoord a b point := by
  intro same
  have fourNonzero : 4 • point ≠ 0 :=
    nsmul_nonzero_of_eleven_torsion point nonzero killed 4 (by decide)
  rcases xCoord_fiber_eq_or_neg a b (4 • point) point
      fourNonzero nonzero same with equal | opposite
  · have h3 : 3 • point = 0 := by
      have e : 3 • point + point = point := by
        simpa only [succ_nsmul] using equal
      have e' : 3 • point + point =
          (0 : (shortCurve a b).Point) + point := by simpa using e
      exact add_right_cancel e'
    exact nsmul_nonzero_of_eleven_torsion point nonzero killed 3
      (by decide) h3
  · have h5 : 5 • point = 0 := by
      have e : 4 • point + point = 0 := by
        rw [opposite]
        exact neg_add_cancel point
      simpa only [succ_nsmul] using e
    exact nsmul_nonzero_of_eleven_torsion point nonzero killed 5
      (by decide) h5

theorem matrix_ne_scalar_four
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (coordinates :
      (AddSubgroup.torsionBy
        (shortCurve ((-95051 : ℤ) : K)
          ((11279326 : ℤ) : K)).Point 11) ≃ₗ[ZMod 11]
        (Fin 2 → ZMod 11))
    (matrix : Matrix (Fin 2) (Fin 2) (ZMod 11))
    (represents : ∀ point,
      coordinates
        (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          field (-95051) 11279326 11 point) =
        matrix *ᵥ coordinates point) :
    matrix ≠ (4 : ZMod 11) • 1 := by
  intro scalar
  obtain ⟨point, nonzero, killed, fixedX⟩ :=
    Cryptopals.SchoofPsi11RationalRoot.exists_eleven_torsion_point_fixed_x
      (K := K)
  let torsion : AddSubgroup.torsionBy
      (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Point 11 :=
    ⟨point, AddSubgroup.torsionBy.nsmul_iff.mpr killed⟩
  let frobenius :=
    Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
      (K := K) field (-95051) 11279326 11
  have coordinatesEqual : coordinates (frobenius torsion) =
      coordinates (4 • torsion) := by
    rw [represents torsion, scalar, Matrix.smul_mulVec,
      Matrix.one_mulVec, ← map_smul]
    ext i
    simp
  have torsionEqual : frobenius torsion = 4 • torsion :=
    coordinates.injective coordinatesEqual
  have pointEqual := congrArg Subtype.val torsionEqual
  have xEqual := congrArg
    (xCoord ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)) pointEqual
  change xCoord ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)
      (Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
        (K := K) (-95051) 11279326 field point) =
    xCoord ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)
      (4 • point) at xEqual
  rw [fixedX] at xEqual
  exact fourfold_x_ne_self ((-95051 : ℤ) : K)
    ((11279326 : ℤ) : K) point nonzero killed xEqual.symm

theorem published_eleven_torsion_trace_three
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (shortCurve ((-95051 : ℤ) : K)
            ((11279326 : ℤ) : K)).Point 11) ≃ₗ[ZMod 11]
          (Fin 2 → ZMod 11),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 11),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              field (-95051) 11279326 11 point) =
            matrix *ᵥ coordinates point) ∧
          matrix.trace = 3 ∧ matrix.det = 7 := by
  obtain ⟨coordinates, matrix, represents, cases⟩ :=
    Cryptopals.SchoofPsi11ScalarTen.published_matrix_cases_without_ten
      (K := K)
  refine ⟨coordinates, matrix, represents, ?_⟩
  rcases cases with good | four
  · exact good
  · exact False.elim (matrix_ne_scalar_four coordinates matrix represents four)

end Cryptopals.SchoofPsi11ScalarFour
