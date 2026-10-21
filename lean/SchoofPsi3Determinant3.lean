import SchoofProjectiveCoordinateBridge
import SEAThreeEulerSign
import SEAThreeTwistBridge

/-! Final composition of the level-three Schoof determinant route. -/
namespace Cryptopals.SchoofPsi3Determinant3

open Cryptopals.SchoofTorsionRing
open Cryptopals.SchoofPsi3RootFrobenius
open Cryptopals.SchoofProjectiveCoordinateBridge
open Cryptopals.SEAThreeParity
open Cryptopals.QuadraticTwistCount
open scoped Matrix
open Polynomial

local instance {G : Type*} [AddCommGroup G] :
    Module (ZMod 3) (AddSubgroup.torsionBy G 3) :=
  AddSubgroup.torsionBy.zmodModule

private theorem sign_cast_eq_one_iff
    {K : Type*} [Field K] (two : (2 : K) ≠ 0)
    {α : Type*} [Fintype α] [DecidableEq α] (σ : Equiv.Perm α) :
    ((σ.sign : K) = 1) ↔ σ.sign = 1 := by
  rcases Int.units_eq_one_or σ.sign with h | h
  · simp [h]
  · have minus_ne_one : (-1 : K) ≠ 1 := by
      intro eq
      apply two
      linear_combination -eq
    simp [h, minus_ne_one]

/-- Pointwise matrix representation fixes the determinant independently of
    the chosen coordinates. -/
private theorem determinant_eq_linearMap_det_of_represents
    {G : Type*} [AddCommGroup G] [Module (ZMod 3) G]
    (coordinates : G ≃ₗ[ZMod 3] (Fin 2 → ZMod 3))
    (f : G →ₗ[ZMod 3] G)
    (M : Matrix (Fin 2) (Fin 2) (ZMod 3))
    (represents : ∀ point, coordinates (f point) = M *ᵥ coordinates point) :
    M.det = LinearMap.det f := by
  have maps : Matrix.toLin' M =
      coordinates.toLinearMap.comp
        (f.comp coordinates.symm.toLinearMap) := by
    apply LinearMap.ext
    intro v
    have h := represents (coordinates.symm v)
    simpa using h.symm
  calc
    M.det = LinearMap.det (Matrix.toLin' M) := by simp
    _ = LinearMap.det
        (coordinates.toLinearMap.comp
          (f.comp coordinates.symm.toLinearMap)) := by rw [maps]
    _ = LinearMap.det f := LinearMap.det_conj f coordinates

/-- A witnessed eigenpoint identifies which of the two fixed-line trace
    candidates occurs. -/
theorem trace_of_three_torsion_eigenpoint
    {G : Type*} [AddCommGroup G] [Module (ZMod 3) G]
    (coordinates : G ≃ₗ[ZMod 3] (Fin 2 → ZMod 3))
    (f : G →ₗ[ZMod 3] G)
    (M : Matrix (Fin 2) (Fin 2) (ZMod 3))
    (represents : ∀ point, coordinates (f point) = M *ᵥ coordinates point)
    (nonzeroDet : M.det ≠ 0)
    (point : G) (pointNe : point ≠ 0)
    (lambda : ZMod 3) (eigen : f point = lambda • point) :
    M.trace = lambda * (1 + M.det) := by
  let v := coordinates point
  have vNe : v ≠ 0 := by
    intro zero
    apply pointNe
    apply coordinates.injective
    simpa [v] using zero
  have componentsNe : v 0 ≠ 0 ∨ v 1 ≠ 0 := by
    by_contra false
    apply vNe
    push Not at false
    funext i
    fin_cases i <;> simp [false.1, false.2]
  have eigVec : M *ᵥ v = lambda • v := by
    rw [← represents]
    simp [v, eigen]
  let aa := M 0 0
  let bb := M 0 1
  let cc := M 1 0
  let dd := M 1 1
  have first : aa * v 0 + bb * v 1 = lambda * v 0 := by
    have h := congrFun eigVec 0
    simpa [aa, bb, Matrix.mulVec, dotProduct, Fin.sum_univ_two] using h
  have second : cc * v 0 + dd * v 1 = lambda * v 1 := by
    have h := congrFun eigVec 1
    simpa [cc, dd, Matrix.mulVec, dotProduct, Fin.sum_univ_two] using h
  have detEq : M.det = aa * dd - bb * cc := by
    rw [matrix_eq_of_entries M, matrix_det]
  have finite := Cryptopals.SEAThreeProjective.eigenvector_trace_formula
    aa bb cc dd lambda (v 0) (v 1)
    (detEq ▸ nonzeroDet) componentsNe first second
  calc
    M.trace = aa + dd := by simp [Matrix.trace, Fin.sum_univ_two, aa, dd]
    _ = lambda * (1 + (aa * dd - bb * cc)) := finite
    _ = lambda * (1 + M.det) := by rw [detEq]

private theorem short_curve_frobenius_lift_fixed
    (p : ℕ) [Fact p.Prime] (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    (x y : K)
    (positive : (Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Nonsingular x y)
    (xFixed : x ^ p = x) (yFixed : y ^ p = y) :
    Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
      (K := K) a b p
      (WeierstrassCurve.Affine.Point.some x y positive) =
        WeierstrassCurve.Affine.Point.some x y positive := by
  obtain ⟨_, mapped⟩ :=
    Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
      (K := K) a b p x y positive
  simpa only [xFixed, yFixed] using mapped

private theorem short_curve_frobenius_lift_negated
    (p : ℕ) [Fact p.Prime] (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    (x y : K)
    (positive : (Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Nonsingular x y)
    (xFixed : x ^ p = x) (yNegated : y ^ p = -y) :
    Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
      (K := K) a b p
      (WeierstrassCurve.Affine.Point.some x y positive) =
        -WeierstrassCurve.Affine.Point.some x y positive := by
  obtain ⟨_, mapped⟩ :=
    Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_some
      (K := K) a b p x y positive
  have negYeq : (Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).negY x y = -y := by
    simp [Cryptopals.QuadraticTwistCount.shortCurve,
      WeierstrassCurve.Affine.negY]
  have negative : (Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Nonsingular x (-y) := by
    rw [← negYeq]
    exact ((Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).nonsingular_neg x y).mpr positive
  have mapped' :
      Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
        (K := K) a b p
        (WeierstrassCurve.Affine.Point.some x y positive) =
          WeierstrassCurve.Affine.Point.some x (-y) negative := by
    simpa only [xFixed, yNegated] using mapped
  rw [mapped']
  rw [WeierstrassCurve.Affine.Point.neg_some]
  simp only [WeierstrassCurve.Affine.Point.some.injEq, true_and]
  exact negYeq.symm

/-- The first fixed-point/count direction holds at every auxiliary prime:
    a nonzero Frobenius-fixed torsion point forces divisibility of the
    rational curve order. -/
theorem fixed_three_torsion_implies_three_dvd_curve_order
    (p : ℕ) [Fact p.Prime] (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point 3)
    (nonzero : point ≠ 0)
    (fixed : Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
      (K := K) p a b 3 point = point) :
    3 ∣ Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).Point := by
  have underlyingNe : (point :
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point) ≠ 0 := by
    intro zero
    exact nonzero (Subtype.ext zero)
  have torsion : 3 • (point :
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point) = 0 :=
    AddSubgroup.torsionBy.nsmul_iff.mp point.property
  have underlyingFixed :
      Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
        (K := K) a b p (point :
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point) = point := by
    have equality := congrArg Subtype.val fixed
    simpa only [Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius_apply]
      using equality
  exact Cryptopals.SchoofFrobeniusPoint.auxiliary_prime_dvd_card_of_fixed_torsion
    (K := K) a b p 3 point underlyingNe torsion underlyingFixed

theorem determinant_two_trace_zero_implies_three_dvd_curve_order
    (p : ℕ) [Fact p.Prime] (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (coordinates :
      (AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point 3) ≃ₗ[ZMod 3]
        (Fin 2 → ZMod 3))
    (M : Matrix (Fin 2) (Fin 2) (ZMod 3))
    (represents : ∀ point,
      coordinates
        (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b 3 point) = M *ᵥ coordinates point)
    (determinant : M.det = 2) (trace : M.trace = 0) :
    3 ∣ Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).Point := by
  let aa := M 0 0
  let bb := M 0 1
  let cc := M 1 0
  let dd := M 1 1
  have matrixEq : M = matrix aa bb cc dd := matrix_eq_of_entries M
  have detEntries : aa * dd - bb * cc = 2 := by
    rw [matrixEq, matrix_det] at determinant
    exact determinant
  have traceEntries : aa + dd = 0 := by
    simpa [Matrix.trace, Fin.sum_univ_two, aa, dd] using trace
  obtain ⟨x, y, vectorNe, first, second⟩ :=
    Cryptopals.SEAThreeProjective.determinant_two_trace_zero_has_fixed_vector
      aa bb cc dd detEntries traceEntries
  let vector : Fin 2 → ZMod 3 := ![x, y]
  have vectorNonzero : vector ≠ 0 := by
    intro zero
    have xZero : x = 0 := by
      have h := congrFun zero 0
      simpa [vector] using h
    have yZero : y = 0 := by
      have h := congrFun zero 1
      simpa [vector] using h
    exact vectorNe.elim (fun h => h xZero) (fun h => h yZero)
  have fixedVector : M *ᵥ vector = vector := by
    rw [matrixEq]
    funext i
    fin_cases i
    · simpa [matrix, vector, Matrix.mulVec, dotProduct,
        Fin.sum_univ_two] using first
    · simpa [matrix, vector, Matrix.mulVec, dotProduct,
        Fin.sum_univ_two] using second
  let point := coordinates.symm vector
  have pointNe : point ≠ 0 := by
    intro zero
    apply vectorNonzero
    have h := congrArg coordinates zero
    simpa [point] using h
  have fixedPoint :
      Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) p a b 3 point = point := by
    apply coordinates.injective
    rw [represents, coordinates.apply_symm_apply]
    exact fixedVector
  exact fixed_three_torsion_implies_three_dvd_curve_order
    p a b point pointNe fixedPoint

theorem actual_root_frobenius_sign_one_iff_mod_three_one
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    (three : (3 : K) ≠ 0) :
    ((rootFrobeniusPerm p a b three).sign : K) = 1 ↔
      p % 3 = 1 := by
  obtain ⟨x, y, z, σ, factor, vandermonde_ne, permutes, signLaw⟩ :=
    exists_actual_psi3_frobenius_sign_law
      p large a b nonsingular (K := K)
  have hostFactor : hostPsi3 (a : K) (b : K) =
      C (3 : K) * (X - C x) * (X - C y) * (X - C z) *
        (X - C (Cryptopals.SchoofPsi3RootDiscriminant.fourthRoot x y z)) := by
    simpa only [WeierstrassCurve.preΨ_three, ← hostPsi3_eq_classical]
      using factor
  have card := hostPsi3_rootSet_card_four
    p a b large nonsingular (K := K)
  have signs := sign_of_root_index_perm
    p a b three card x y z hostFactor vandermonde_ne σ permutes
  rw [← signs]
  exact signLaw

theorem actual_matrix_det_one_iff_root_frobenius_even
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0) :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3) ≃ₗ[ZMod 3]
          (Fin 2 → ZMod 3),
      ∃ M : Matrix (Fin 2) (Fin 2) (ZMod 3),
      (∀ point,
        coordinates
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) = M *ᵥ coordinates point) ∧
      M.det ≠ 0 ∧
      (M.det = 1 ↔ (rootFrobeniusPerm p a b three).sign = 1) := by
  obtain ⟨coordinates, M, determinant, represents, matrixAction⟩ :=
    actual_three_torsion_projective_matrix
      p a b large nonsingularBase (K := K)
  let aa := M 0 0
  let bb := M 0 1
  let cc := M 1 0
  let dd := M 1 1
  have matrixEq : M = matrix aa bb cc dd := matrix_eq_of_entries M
  have entriesNonzero : aa * dd - bb * cc ≠ 0 := by
    rw [matrixEq, matrix_det] at determinant
    exact determinant
  have action (line : Projectivization (ZMod 3)
      (AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point 3)) :
      projectivizationEquiv coordinates
        (Cryptopals.SchoofPsi3ProjectiveRoot.projectiveFrobenius
          (K := K) p a b line) =
      Projectivization.map (matrix aa bb cc dd).mulVecLin
        (matrix_mulVec_injective aa bb cc dd entriesNonzero)
        (projectivizationEquiv coordinates line) := by
    obtain ⟨_, same⟩ := matrixAction line
    simpa only [← matrixEq] using same
  have rootsAct (line : Projectivization (ZMod 3)
      (AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point 3)) :=
    Cryptopals.SchoofPsi3ProjectiveRoot.projectiveRoot_frobenius_equivariant
      p a b two three nonsingularK line
  have signs := matrix_root_permutation_sign
    (Cryptopals.SchoofPsi3ProjectiveRoot.projectiveRoot
      (a : K) (b : K) two three nonsingularK)
    (rootFrobeniusPerm p a b three)
    (Cryptopals.SchoofPsi3ProjectiveRoot.projectiveFrobenius
      (K := K) p a b)
    rootsAct (projectivizationEquiv coordinates)
    aa bb cc dd entriesNonzero action
  refine ⟨coordinates, M, represents, determinant, ?_⟩
  rw [matrixEq, matrix_det]
  exact (determinant_one_iff_even_perm
    aa bb cc dd entriesNonzero).trans (by rw [signs])

/-- The actual Frobenius on E[3], in a rank-two basis, has determinant p mod 3.
    The coordinates and their pointwise representation are part of the result. -/
theorem actual_three_torsion_frobenius_det
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0) :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3) ≃ₗ[ZMod 3]
          (Fin 2 → ZMod 3),
      ∃ M : Matrix (Fin 2) (Fin 2) (ZMod 3),
        (∀ point,
          coordinates
            (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
              (K := K) p a b 3 point) = M *ᵥ coordinates point) ∧
        M.det ≠ 0 ∧
        M.det = (p : ZMod 3) := by
  obtain ⟨coordinates, M, represents, determinant, detEven⟩ :=
    actual_matrix_det_one_iff_root_frobenius_even
      p large a b nonsingularBase two three nonsingularK
  have rootEven :
      (rootFrobeniusPerm p a b three).sign = 1 ↔ p % 3 = 1 := by
    rw [← sign_cast_eq_one_iff two]
    exact actual_root_frobenius_sign_one_iff_mod_three_one
      p large a b nonsingularBase three
  have detOne : M.det = 1 ↔ p % 3 = 1 := detEven.trans rootEven
  have nonzeroMod : p % 3 ≠ 0 := by
    intro zero
    have divides : 3 ∣ p := Nat.dvd_of_mod_eq_zero zero
    have equal : 3 = p :=
      (Nat.prime_dvd_prime_iff_eq (by decide : Nat.Prime 3) Fact.out).mp divides
    omega
  have modCases : p % 3 = 1 ∨ p % 3 = 2 := by
    have bound : p % 3 < 3 := Nat.mod_lt p (by decide)
    omega
  have detCases : M.det = 0 ∨ M.det = 1 ∨ M.det = 2 := by
    have exhaustive : ∀ x : ZMod 3, x = 0 ∨ x = 1 ∨ x = 2 := by decide
    exact exhaustive M.det
  refine ⟨coordinates, M, represents, determinant, ?_⟩
  rcases modCases with modOne | modTwo
  · have cast : (p : ZMod 3) = 1 := by
      apply ZMod.val_injective
      norm_num [ZMod.val_natCast, ZMod.val_one_eq_one_mod, modOne]
    rw [cast]
    exact detOne.mpr modOne
  · have cast : (p : ZMod 3) = 2 := by
      apply ZMod.val_injective
      norm_num [ZMod.val_natCast, ZMod.val_two_eq_two_mod, modTwo]
    rw [cast]
    rcases detCases with zero | one | two
    · exact (determinant zero).elim
    · exfalso
      have modOne : p % 3 = 1 := detOne.mp one
      omega
    · exact two

/-- The now-proved determinant supplies a unique residue for the actual
    level-three Schoof trace test, without a pairing premise. -/
theorem actual_three_torsion_trace_residue
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0) :
    ∃ t : ℕ, t < 3 ∧
      (∀ point : AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3,
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b 3
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) + p • point =
          t • Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) ∧
      (∀ point : AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3,
        point ≠ 0 → ∀ candidate : ℕ, candidate < 3 →
        (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b 3
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) + p • point =
          candidate • Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) → candidate = t) := by
  obtain ⟨coordinates, M, represents, determinant, detEq⟩ :=
    actual_three_torsion_frobenius_det
      p large a b nonsingularBase two three nonsingularK
  have primeToAux : (p : ZMod 3) ≠ 0 := by
    rw [← detEq]
    exact determinant
  refine ⟨M.trace.val, ZMod.val_lt _, ?_, ?_⟩
  · intro point
    exact Cryptopals.SchoofFrobeniusMatrix.trace_scan_of_rank_two_representation
      3 p M.trace.val coordinates
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) p a b 3)
      M represents detEq (ZMod.natCast_zmod_val M.trace).symm point
  · intro point pointNonzero candidate candidateBound candidateEquation
    exact Cryptopals.SchoofFrobeniusMatrix.unique_trace_residue_of_rank_two_representation
      3 p M.trace.val candidate coordinates
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) p a b 3)
      M represents detEq primeToAux
      (ZMod.natCast_zmod_val M.trace).symm
      point pointNonzero (ZMod.val_lt _) candidateBound candidateEquation

/-- The determinant statement also holds for the canonical matrix used by
    the general Schoof trace API, since matrix determinant is basis invariant. -/
theorem canonical_three_torsion_frobenius_det
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    [Fintype (AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point 3)]
    (card : Fintype.card (AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point 3) = 3 ^ 2) :
    (Cryptopals.SchoofFrobeniusMatrix.matrixOfEndomorphism 3 card
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) p a b 3)).det = (p : ZMod 3) := by
  obtain ⟨coordinates, M, represents, _, determinant⟩ :=
    actual_three_torsion_frobenius_det
      p large a b nonsingularBase two three nonsingularK
  let frobenius := Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
    (K := K) p a b 3
  let canonical := Cryptopals.SchoofFrobeniusMatrix.matrixOfEndomorphism
    3 card frobenius
  have chosenDet := determinant_eq_linearMap_det_of_represents
    coordinates frobenius M represents
  have canonicalDet := determinant_eq_linearMap_det_of_represents
    (Cryptopals.SchoofFrobeniusMatrix.coordinatesOfCard 3 card)
    frobenius canonical
    (Cryptopals.SchoofFrobeniusMatrix.matrixOfEndomorphism_represents
      3 card frobenius)
  change canonical.det = (p : ZMod 3)
  rw [canonicalDet, ← chosenDet]
  exact determinant

/-- A Frobenius-fixed root of the actual three-division polynomial forces
    the expected two Elkies trace candidates for the actual torsion matrix. -/
theorem actual_fixed_psi3_root_trace_candidates
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (root : (hostPsi3 (a : K) (b : K)).rootSet K)
    (fixed : rootFrobeniusPerm p a b three root = root) :
    ∃ M : Matrix (Fin 2) (Fin 2) (ZMod 3),
      M.det = (p : ZMod 3) ∧
      ∃ lambda : ZMod 3, lambda ≠ 0 ∧
        M.trace = lambda * (1 + (p : ZMod 3)) := by
  obtain ⟨coordinates, M, determinantNe, represents, matrixAction⟩ :=
    actual_three_torsion_projective_matrix
      p a b large nonsingularBase (K := K)
  obtain ⟨otherCoordinates, N, otherRepresents, _, detN⟩ :=
    actual_three_torsion_frobenius_det
      p large a b nonsingularBase two three nonsingularK
  let f := Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
    (K := K) p a b 3
  have detM : M.det = (p : ZMod 3) := by
    rw [determinant_eq_linearMap_det_of_represents coordinates f M represents,
      ← determinant_eq_linearMap_det_of_represents
        otherCoordinates f N otherRepresents]
    exact detN
  let rootEquiv := Cryptopals.SchoofPsi3ProjectiveRoot.projectiveRoot
    (a : K) (b : K) two three nonsingularK
  let line := rootEquiv.symm root
  have lineFixed :
      Cryptopals.SchoofPsi3ProjectiveRoot.projectiveFrobenius
        (K := K) p a b line = line := by
    apply rootEquiv.injective
    rw [Cryptopals.SchoofPsi3ProjectiveRoot.projectiveRoot_frobenius_equivariant]
    simpa [rootEquiv, line] using fixed
  let aa := M 0 0
  let bb := M 0 1
  let cc := M 1 0
  let dd := M 1 1
  have matrixEq : M = matrix aa bb cc dd := matrix_eq_of_entries M
  have entriesNonzero : aa * dd - bb * cc ≠ 0 := by
    rw [matrixEq, matrix_det] at determinantNe
    exact determinantNe
  let index := lineEquiv.symm (projectivizationEquiv coordinates line)
  have imageFixed : Cryptopals.SEAThreeProjective.image aa bb cc dd index =
      index := by
    apply lineEquiv.injective
    have action := lineEquiv_matrix_action aa bb cc dd entriesNonzero index
    rw [imagePerm_apply] at action
    rw [← action]
    have transported := (matrixAction line).2
    simpa only [index, Equiv.apply_symm_apply, lineFixed, ← matrixEq]
      using transported.symm
  obtain ⟨lambda, lambdaNe, traceCandidate⟩ :=
    Cryptopals.SEAThreeProjective.fixed_line_trace_candidates
      aa bb cc dd entriesNonzero index imageFixed
  refine ⟨M, detM, lambda, lambdaNe, ?_⟩
  have traceEq : M.trace = aa + dd := by
    simp [Matrix.trace, Fin.sum_univ_two, aa, dd]
  calc
    M.trace = aa + dd := traceEq
    _ = lambda * (1 + (aa * dd - bb * cc)) := traceCandidate
    _ = lambda * (1 + (p : ZMod 3)) := by
      rw [← matrix_det, ← matrixEq, detM]

/-- The Euler symbol used by the host Elkies branch is the actual
    coordinate-power Frobenius sign on a lifted three-torsion point. -/
theorem actual_fixed_psi3_root_euler_sign
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (root : (hostPsi3 (a : K) (b : K)).rootSet K)
    (fixed : rootFrobeniusPerm p a b three root = root) :
    ∃ y : K, y ≠ 0 ∧
      y ^ 2 = (root : K) ^ 3 + (a : K) * root + (b : K) ∧
      let symbol := ((root : K) ^ 3 + (a : K) * root + (b : K)) ^
        ((p - 1) / 2)
      y ^ p = y * symbol ∧ (symbol = 1 ∨ symbol = -1) := by
  have xFixed : (root : K) ^ p = root := by
    have equal := congrArg Subtype.val fixed
    simpa only [rootFrobeniusPerm_apply] using equal
  have polynomialNe := hostPsi3_nonzero (a : K) (b : K) three
  have rootEval : (hostPsi3 (a : K) (b : K)).eval (root : K) = 0 := by
    simpa [Polynomial.aeval_def] using
      (Polynomial.mem_rootSet_of_ne polynomialNe).mp root.2
  obtain ⟨y, positive, _, yNonzero, _, _, _⟩ :=
    Cryptopals.SchoofPsi3TorsionCount.psi3_root_two_order_three_points
      (a : K) (b : K) root two nonsingularK rootEval
  have onCurve : y ^ 2 = (root : K) ^ 3 + (a : K) * root + (b : K) := by
    have equation :=
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).equation_iff_nonsingular.mpr positive
    rw [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).equation_iff] at equation
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using equation
  have odd : p % 2 = 1 := by
    have hp2 : p ≠ 2 := by omega
    exact (Nat.Prime.mod_two_eq_one_iff_ne_two Fact.out).mpr hp2
  refine ⟨y, yNonzero, onCurve, ?_⟩
  exact Cryptopals.SEAThreeEulerSign.frobenius_y_sign_of_fixed_x
    p odd a b (root : K) y xFixed yNonzero onCurve

/-- The host's Euler sign selects the exact level-three Elkies trace
    residue of the actual curve Frobenius, not just one of two candidates. -/
theorem actual_elkies_trace_from_fixed_root
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (root : (hostPsi3 (a : K) (b : K)).rootSet K)
    (fixed : rootFrobeniusPerm p a b three root = root) :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3) ≃ₗ[ZMod 3]
          (Fin 2 → ZMod 3),
      ∃ M : Matrix (Fin 2) (Fin 2) (ZMod 3),
      (∀ point,
        coordinates
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) = M *ᵥ coordinates point) ∧
      M.det = (p : ZMod 3) ∧
      M.trace =
        (if ((root : K) ^ 3 + (a : K) * root + (b : K)) ^
              ((p - 1) / 2) = 1 then (1 : ZMod 3) else -1) *
          (1 + (p : ZMod 3)) ∧
      (((root : K) ^ 3 + (a : K) * root + (b : K)) ^
          ((p - 1) / 2) = 1 →
        3 ∣ Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
          (a : ZMod p) (b : ZMod p)).Point) := by
  obtain ⟨coordinates, M, represents, determinantNe, detEq⟩ :=
    actual_three_torsion_frobenius_det
      p large a b nonsingularBase two three nonsingularK
  have xFixed : (root : K) ^ p = root := by
    have equal := congrArg Subtype.val fixed
    simpa only [rootFrobeniusPerm_apply] using equal
  have polynomialNe := hostPsi3_nonzero (a : K) (b : K) three
  have rootEval : (hostPsi3 (a : K) (b : K)).eval (root : K) = 0 := by
    simpa [Polynomial.aeval_def] using
      (Polynomial.mem_rootSet_of_ne polynomialNe).mp root.2
  obtain ⟨y, positive, _, yNonzero, order, _, _⟩ :=
    Cryptopals.SchoofPsi3TorsionCount.psi3_root_two_order_three_points
      (a : K) (b : K) root two nonsingularK rootEval
  have onCurve : y ^ 2 = (root : K) ^ 3 + (a : K) * root + (b : K) := by
    have equation :=
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).equation_iff_nonsingular.mpr positive
    rw [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).equation_iff] at equation
    simpa [Cryptopals.QuadraticTwistCount.shortCurve] using equation
  have odd : p % 2 = 1 := by
    have hp2 : p ≠ 2 := by omega
    exact (Nat.Prime.mod_two_eq_one_iff_ne_two Fact.out).mpr hp2
  obtain ⟨yPower, symbolCases⟩ :=
    Cryptopals.SEAThreeEulerSign.frobenius_y_sign_of_fixed_x
      p odd a b (root : K) y xFixed yNonzero onCurve
  let point : (Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point :=
    WeierstrassCurve.Affine.Point.some root y positive
  have killed : 3 • point = 0 := by
    rw [← order]
    exact addOrderOf_nsmul_eq_zero _
  let member : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point 3 :=
    ⟨point, AddSubgroup.torsionBy.nsmul_iff.mpr killed⟩
  have memberNe : member ≠ 0 := by
    intro zero
    have pointZero : point = 0 := congrArg Subtype.val zero
    simp [point] at pointZero
  let f := Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
    (K := K) p a b 3
  refine ⟨coordinates, M, represents, detEq, ?_⟩
  by_cases positiveSign :
      ((root : K) ^ 3 + (a : K) * root + (b : K)) ^
        ((p - 1) / 2) = 1
  · have yFixed : y ^ p = y := by
      rw [yPower, positiveSign]
      ring
    have pointFixed :
        Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
          (K := K) a b p point = point :=
      short_curve_frobenius_lift_fixed p a b (root : K) y positive xFixed yFixed
    have eigen : f member = (1 : ZMod 3) • member := by
      apply Subtype.ext
      change (f member).val = ((1 : ZMod 3) • member).val
      simpa only [one_smul, f,
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius_apply,
        member] using pointFixed
    have trace := trace_of_three_torsion_eigenpoint
      coordinates f M represents determinantNe member memberNe 1 eigen
    refine ⟨by simpa [positiveSign, detEq] using trace, ?_⟩
    intro _
    apply fixed_three_torsion_implies_three_dvd_curve_order
      p a b member memberNe
    simpa only [one_smul] using eigen
  · have negativeSign :
        ((root : K) ^ 3 + (a : K) * root + (b : K)) ^
          ((p - 1) / 2) = -1 :=
      symbolCases.resolve_left positiveSign
    have yNegated : y ^ p = -y := by
      rw [yPower, negativeSign]
      ring
    have pointNegated :
        Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
          (K := K) a b p point = -point :=
      short_curve_frobenius_lift_negated p a b (root : K) y positive xFixed yNegated
    have eigen : f member = (-1 : ZMod 3) • member := by
      apply Subtype.ext
      change (f member).val = ((-1 : ZMod 3) • member).val
      have negMember : (-member).val = -point := rfl
      simpa only [neg_one_smul, f,
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius_apply,
        negMember] using pointNegated
    have trace := trace_of_three_torsion_eigenpoint
      coordinates f M represents determinantNe member memberNe (-1) eigen
    refine ⟨by simpa [positiveSign, detEq] using trace, ?_⟩
    intro impossible
    exact (positiveSign impossible).elim

/-- The Euler-selected value is the unique residue accepted by the
    actual level-three Schoof characteristic equation. -/
theorem actual_elkies_trace_scan_from_fixed_root
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (root : (hostPsi3 (a : K) (b : K)).rootSet K)
    (fixed : rootFrobeniusPerm p a b three root = root) :
    ∃ t : ℕ, t < 3 ∧
      (t : ZMod 3) =
        (if ((root : K) ^ 3 + (a : K) * root + (b : K)) ^
              ((p - 1) / 2) = 1 then (1 : ZMod 3) else -1) *
          (1 + (p : ZMod 3)) ∧
      ∀ point : AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3,
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b 3
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) + p • point =
          t • Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point := by
  obtain ⟨coordinates, M, represents, determinant, trace, _⟩ :=
    actual_elkies_trace_from_fixed_root
      p large a b nonsingularBase two three nonsingularK root fixed
  refine ⟨M.trace.val, ZMod.val_lt _, ?_, ?_⟩
  · rw [ZMod.natCast_zmod_val]
    exact trace
  · intro point
    exact Cryptopals.SchoofFrobeniusMatrix.trace_scan_of_rank_two_representation
      3 p M.trace.val coordinates
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) p a b 3)
      M represents determinant (ZMod.natCast_zmod_val M.trace).symm point

/-- In the positive Euler-sign branch, rational three-torsion proves the
    required point-count congruence directly by Lagrange's theorem. -/
theorem positive_elkies_trace_matches_curve_order
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (root : (hostPsi3 (a : K) (b : K)).rootSet K)
    (fixed : rootFrobeniusPerm p a b three root = root)
    (positiveSign :
      ((root : K) ^ 3 + (a : K) * root + (b : K)) ^
        ((p - 1) / 2) = 1) :
    ∃ t : ℕ, t < 3 ∧
      (t : ZMod 3) =
        (((p : ℤ) + 1 -
          Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
            (a : ZMod p) (b : ZMod p)).Point : ℤ) : ZMod 3) ∧
      ∀ point : AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3,
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b 3
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) + p • point =
          t • Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point := by
  obtain ⟨t, bound, traceEq, scan⟩ :=
    actual_elkies_trace_scan_from_fixed_root
      p large a b nonsingularBase two three nonsingularK root fixed
  obtain ⟨_, _, _, _, _, countDiv⟩ :=
    actual_elkies_trace_from_fixed_root
      p large a b nonsingularBase two three nonsingularK root fixed
  have countZero :
      (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
        (a : ZMod p) (b : ZMod p)).Point : ZMod 3) = 0 :=
    (ZMod.natCast_eq_zero_iff _ _).mpr (countDiv positiveSign)
  refine ⟨t, bound, ?_, scan⟩
  simp only [positiveSign, ↓reduceIte, _root_.one_mul] at traceEq
  simpa only [Int.cast_sub, Int.cast_add, Int.cast_natCast,
    Int.cast_one, countZero, sub_zero, add_comm] using traceEq

/-- When p is two modulo three, the negative Euler eigenvalue forces a
    second, rational eigenline. Hence the curve order is also zero mod 3. -/
theorem negative_elkies_mod_two_trace_matches_curve_order
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (modTwo : p % 3 = 2)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (root : (hostPsi3 (a : K) (b : K)).rootSet K)
    (fixed : rootFrobeniusPerm p a b three root = root)
    (negativeSign :
      ((root : K) ^ 3 + (a : K) * root + (b : K)) ^
        ((p - 1) / 2) = -1) :
    ∃ t : ℕ, t < 3 ∧
      (t : ZMod 3) =
        (((p : ℤ) + 1 -
          Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
            (a : ZMod p) (b : ZMod p)).Point : ℤ) : ZMod 3) ∧
      ∀ point : AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3,
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b 3
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) + p • point =
          t • Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point := by
  have pcast : (p : ZMod 3) = 2 := by
    apply ZMod.val_injective
    norm_num [ZMod.val_natCast, ZMod.val_two_eq_two_mod, modTwo]
  have signNotOne :
      ((root : K) ^ 3 + (a : K) * root + (b : K)) ^
        ((p - 1) / 2) ≠ 1 := by
    rw [negativeSign]
    intro eq
    apply two
    linear_combination -eq
  obtain ⟨coordinates, M, represents, detEq, traceEq, _⟩ :=
    actual_elkies_trace_from_fixed_root
      p large a b nonsingularBase two three nonsingularK root fixed
  have detTwo : M.det = 2 := by rw [detEq, pcast]
  have traceZero : M.trace = 0 := by
    simp only [signNotOne, ↓reduceIte, pcast] at traceEq
    norm_num at traceEq
    exact traceEq
  have countDiv := determinant_two_trace_zero_implies_three_dvd_curve_order
    p a b coordinates M represents detTwo traceZero
  have countZero :
      (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
        (a : ZMod p) (b : ZMod p)).Point : ZMod 3) = 0 :=
    (ZMod.natCast_eq_zero_iff _ _).mpr countDiv
  obtain ⟨t, bound, selected, scan⟩ :=
    actual_elkies_trace_scan_from_fixed_root
      p large a b nonsingularBase two three nonsingularK root fixed
  refine ⟨t, bound, ?_, scan⟩
  have selectedZero : (t : ZMod 3) = 0 := by
    simp only [signNotOne, ↓reduceIte, pcast] at selected
    norm_num at selected
    exact selected
  have targetZero :
      (((p : ℤ) + 1 -
        Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
          (a : ZMod p) (b : ZMod p)).Point : ℤ) : ZMod 3) = 0 := by
    push_cast
    rw [countZero, pcast]
    decide
  exact selectedZero.trans targetZero.symm

/-- Descent of a fixed algebraic-closure root and its negative Euler symbol
    to the prime field, followed by the explicit quadratic-twist count. -/
theorem negative_fixed_root_base_order_mod_three
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    (three : (3 : K) ≠ 0)
    (root : (hostPsi3 (a : K) (b : K)).rootSet K)
    (fixed : rootFrobeniusPerm p a b three root = root)
    (negativeSign :
      ((root : K) ^ 3 + (a : K) * root + (b : K)) ^
        ((p - 1) / 2) = -1) :
    (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).Point : ZMod 3) =
      ((2 * p + 2 : ℕ) : ZMod 3) := by
  let φ := ZMod.castHom (m := p) dvd_rfl K
  have xFixed : (root : K) ^ p = root := by
    have equal := congrArg Subtype.val fixed
    simpa only [rootFrobeniusPerm_apply] using equal
  obtain ⟨x, xMap⟩ :=
    (Cryptopals.SchoofFrobeniusPoint.frobenius_fixed_iff_zmod_cast
      p (root : K)).mp xFixed
  have xMap' : φ x = (root : K) := xMap
  have rootEval : (hostPsi3 (a : K) (b : K)).eval (root : K) = 0 := by
    have polynomialNe := hostPsi3_nonzero (a : K) (b : K) three
    simpa [Polynomial.aeval_def] using
      (Polynomial.mem_rootSet_of_ne polynomialNe).mp root.2
  have rootBase :
      (hostPsi3 (a : ZMod p) (b : ZMod p)).eval x = 0 := by
    apply φ.injective
    have mapped : φ ((hostPsi3 (a : ZMod p) (b : ZMod p)).eval x) =
        (hostPsi3 (a : K) (b : K)).eval (root : K) := by
      rw [hostPsi3_eval, hostPsi3_eval]
      simp only [map_mul, map_add, map_sub, map_pow,
        map_ofNat, map_intCast]
      rw [xMap']
    rw [mapped, rootEval, map_zero]
  have dMap : φ (x ^ 3 + (a : ZMod p) * x + (b : ZMod p)) =
      (root : K) ^ 3 + (a : K) * root + (b : K) := by
    simp only [map_add, map_mul, map_pow, map_intCast]
    rw [xMap']
  have negativeBase :
      (x ^ 3 + (a : ZMod p) * x + (b : ZMod p)) ^
        ((p - 1) / 2) = -1 := by
    apply φ.injective
    rw [map_pow, dMap, map_neg, map_one]
    exact negativeSign
  exact Cryptopals.SEAThreeTwistBridge.negative_euler_root_base_order_mod_three
    p large a b nonsingularBase x rootBase negativeBase

/-- The constructive twist closes the negative-sign rational-root branch
    for every characteristic greater than three. -/
theorem negative_elkies_trace_matches_curve_order
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (root : (hostPsi3 (a : K) (b : K)).rootSet K)
    (fixed : rootFrobeniusPerm p a b three root = root)
    (negativeSign :
      ((root : K) ^ 3 + (a : K) * root + (b : K)) ^
        ((p - 1) / 2) = -1) :
    ∃ t : ℕ, t < 3 ∧
      (t : ZMod 3) =
        (((p : ℤ) + 1 -
          Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
            (a : ZMod p) (b : ZMod p)).Point : ℤ) : ZMod 3) ∧
      ∀ point : AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3,
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b 3
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) + p • point =
          t • Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point := by
  have signNotOne :
      ((root : K) ^ 3 + (a : K) * root + (b : K)) ^
        ((p - 1) / 2) ≠ 1 := by
    rw [negativeSign]
    intro eq
    apply two
    linear_combination -eq
  have countEq := negative_fixed_root_base_order_mod_three
    p large a b nonsingularBase three root fixed negativeSign
  obtain ⟨t, bound, selected, scan⟩ :=
    actual_elkies_trace_scan_from_fixed_root
      p large a b nonsingularBase two three nonsingularK root fixed
  have selectedEq : (t : ZMod 3) = -(1 + (p : ZMod 3)) := by
    simpa only [signNotOne, ↓reduceIte, neg_one_mul] using selected
  have targetEq :
      (((p : ℤ) + 1 -
        Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
          (a : ZMod p) (b : ZMod p)).Point : ℤ) : ZMod 3) =
        -(1 + (p : ZMod 3)) := by
    push_cast
    rw [countEq]
    simp only [Nat.cast_add, Nat.cast_mul, Nat.cast_ofNat]
    ring
  exact ⟨t, bound, selectedEq.trans targetEq.symm, scan⟩

/-- Complete level-three Elkies mathematics for any Frobenius-fixed
    three-division root: the host sign test yields the actual integer
    point-count trace residue and the actual torsion scan equation. -/
theorem fixed_psi3_root_trace_matches_curve_order
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (root : (hostPsi3 (a : K) (b : K)).rootSet K)
    (fixed : rootFrobeniusPerm p a b three root = root) :
    ∃ t : ℕ, t < 3 ∧
      (t : ZMod 3) =
        (((p : ℤ) + 1 -
          Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
            (a : ZMod p) (b : ZMod p)).Point : ℤ) : ZMod 3) ∧
      ∀ point : AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3,
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b 3
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) + p • point =
          t • Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point := by
  obtain ⟨y, yNonzero, onCurve, yPower, signCases⟩ :=
    actual_fixed_psi3_root_euler_sign
      p large a b two three nonsingularK root fixed
  rcases signCases with positive | negative
  · exact positive_elkies_trace_matches_curve_order
      p large a b nonsingularBase two three nonsingularK
      root fixed positive
  · exact negative_elkies_trace_matches_curve_order
      p large a b nonsingularBase two three nonsingularK
      root fixed negative

/-- The input form used by the hosts: a root in the prime field itself.
    No separate Frobenius-fixedness hypothesis is required. -/
theorem base_psi3_root_trace_matches_curve_order
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (x : ZMod p)
    (rootBase : (hostPsi3 (a : ZMod p) (b : ZMod p)).eval x = 0) :
    ∃ t : ℕ, t < 3 ∧
      (t : ZMod 3) =
        (((p : ℤ) + 1 -
          Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
            (a : ZMod p) (b : ZMod p)).Point : ℤ) : ZMod 3) ∧
      ∀ point : AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3,
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b 3
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) + p • point =
          t • Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point := by
  let φ := ZMod.castHom (m := p) dvd_rfl K
  have mappedEval : (hostPsi3 (a : K) (b : K)).eval (φ x) = 0 := by
    have mapped := congrArg φ rootBase
    have evalMap : φ ((hostPsi3 (a : ZMod p) (b : ZMod p)).eval x) =
        (hostPsi3 (a : K) (b : K)).eval (φ x) := by
      rw [hostPsi3_eval, hostPsi3_eval]
      simp only [map_mul, map_add, map_sub, map_pow,
        map_ofNat, map_intCast]
    rw [evalMap, map_zero] at mapped
    exact mapped
  have polynomialNe := hostPsi3_nonzero (a : K) (b : K) three
  let root : (hostPsi3 (a : K) (b : K)).rootSet K :=
    ⟨φ x, (Polynomial.mem_rootSet_of_ne polynomialNe).mpr
      (by simpa [Polynomial.aeval_def] using mappedEval)⟩
  have fixed := rootFrobeniusPerm_fixed_of_base_coordinate
    p a b three root x (by rfl)
  exact fixed_psi3_root_trace_matches_curve_order
    p large a b nonsingularBase two three nonsingularK root fixed

/-- A rootless level-three Frobenius action has no fixed projective line
    in the actual three-torsion representation. -/
theorem rootless_actual_matrix_no_fixed_line
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (noRoot : ∀ x : ZMod p,
      (hostPsi3 (a : ZMod p) (b : ZMod p)).eval x ≠ 0) :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3) ≃ₗ[ZMod 3]
          (Fin 2 → ZMod 3),
      ∃ M : Matrix (Fin 2) (Fin 2) (ZMod 3),
      (∀ point,
        coordinates
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) = M *ᵥ coordinates point) ∧
      M.det = (p : ZMod 3) ∧
      ∀ i : Fin 4,
        Cryptopals.SEAThreeProjective.image
          (M 0 0) (M 0 1) (M 1 0) (M 1 1) i ≠ i := by
  obtain ⟨coordinates, M, determinantNe, represents, matrixAction⟩ :=
    actual_three_torsion_projective_matrix
      p a b large nonsingularBase (K := K)
  obtain ⟨otherCoordinates, N, otherRepresents, _, detN⟩ :=
    actual_three_torsion_frobenius_det
      p large a b nonsingularBase two three nonsingularK
  let f := Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
    (K := K) p a b 3
  have detM : M.det = (p : ZMod 3) := by
    rw [determinant_eq_linearMap_det_of_represents coordinates f M represents,
      ← determinant_eq_linearMap_det_of_represents
        otherCoordinates f N otherRepresents]
    exact detN
  let aa := M 0 0
  let bb := M 0 1
  let cc := M 1 0
  let dd := M 1 1
  have matrixEq : M = matrix aa bb cc dd := matrix_eq_of_entries M
  let projectiveCoordinates := projectivizationEquiv coordinates
  let rootEquiv := Cryptopals.SchoofPsi3ProjectiveRoot.projectiveRoot
    (a : K) (b : K) two three nonsingularK
  have noFixedImage : ∀ i : Fin 4,
      Cryptopals.SEAThreeProjective.image aa bb cc dd i ≠ i := by
    intro i imageFixed
    let line := projectiveCoordinates.symm (lineEquiv i)
    have action := lineEquiv_matrix_action aa bb cc dd
      (by rw [← matrix_det, ← matrixEq]; exact determinantNe) i
    rw [imagePerm_apply, imageFixed] at action
    obtain ⟨_, mapped⟩ := matrixAction line
    have lineFixed :
        Cryptopals.SchoofPsi3ProjectiveRoot.projectiveFrobenius
          (K := K) p a b line = line := by
      apply projectiveCoordinates.injective
      calc
        projectiveCoordinates
            (Cryptopals.SchoofPsi3ProjectiveRoot.projectiveFrobenius
              (K := K) p a b line) =
            Projectivization.map M.mulVecLin _
              (projectiveCoordinates line) := mapped
        _ = projectiveCoordinates line := by
          simpa only [line, Equiv.apply_symm_apply, ← matrixEq] using action
    have rootAction :=
      Cryptopals.SchoofPsi3ProjectiveRoot.projectiveRoot_frobenius_equivariant
        p a b two three nonsingularK line
    rw [lineFixed] at rootAction
    exact (rootFrobeniusPerm_no_fixed_of_no_base_root
      p a b three noRoot (rootEquiv line)) rootAction.symm
  refine ⟨coordinates, M, represents, detM, ?_⟩
  simpa only [aa, bb, cc, dd] using noFixedImage

/-- In determinant class one, a rootless actual level-three Frobenius
    matrix has trace zero. -/
theorem rootless_mod_one_actual_matrix_trace_zero
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (modOne : p % 3 = 1)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (noRoot : ∀ x : ZMod p,
      (hostPsi3 (a : ZMod p) (b : ZMod p)).eval x ≠ 0) :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3) ≃ₗ[ZMod 3]
          (Fin 2 → ZMod 3),
      ∃ M : Matrix (Fin 2) (Fin 2) (ZMod 3),
      (∀ point,
        coordinates
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) = M *ᵥ coordinates point) ∧
      M.det = (p : ZMod 3) ∧ M.trace = 0 := by
  obtain ⟨coordinates, M, represents, detM, noFixed⟩ :=
    rootless_actual_matrix_no_fixed_line
      p large a b nonsingularBase two three nonsingularK noRoot
  have pCast : (p : ZMod 3) = 1 := by
    apply ZMod.val_injective
    norm_num [ZMod.val_natCast, ZMod.val_one_eq_one_mod, modOne]
  have detEntries : M 0 0 * M 1 1 - M 0 1 * M 1 0 = 1 := by
    rw [← matrix_det]
    exact detM.trans pCast
  have traceEntries :=
    Cryptopals.SEAThreeProjective.determinant_one_without_fixed_line_has_zero_trace
      (M 0 0) (M 0 1) (M 1 0) (M 1 1) detEntries noFixed
  refine ⟨coordinates, M, represents, detM, ?_⟩
  simpa [Matrix.trace, Fin.sum_univ_two] using traceEntries

theorem rootless_mod_one_trace_matches_curve_order
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (modOne : p % 3 = 1)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (noRoot : ∀ x : ZMod p,
      (hostPsi3 (a : ZMod p) (b : ZMod p)).eval x ≠ 0) :
    ∃ t : ℕ, t < 3 ∧
      (t : ZMod 3) =
        (((p : ℤ) + 1 -
          Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
            (a : ZMod p) (b : ZMod p)).Point : ℤ) : ZMod 3) ∧
      ∀ point : AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3,
        Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
          (K := K) p a b 3
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) + p • point =
          t • Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point := by
  obtain ⟨coordinates, M, represents, detM, traceZero⟩ :=
    rootless_mod_one_actual_matrix_trace_zero
      p large modOne a b nonsingularBase two three nonsingularK noRoot
  have countTwo :=
    Cryptopals.SEAThreeTwistBridge.prime_field_rootless_order_mod_three_one
      p modOne a b nonsingularBase noRoot
  have pCast : (p : ZMod 3) = 1 := by
    apply ZMod.val_injective
    norm_num [ZMod.val_natCast, ZMod.val_one_eq_one_mod, modOne]
  refine ⟨0, by decide, ?_, ?_⟩
  · push_cast
    rw [countTwo, pCast]
    decide
  · intro point
    exact Cryptopals.SchoofFrobeniusMatrix.trace_scan_of_rank_two_representation
      3 p 0 coordinates
      (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
        (K := K) p a b 3)
      M represents detM traceZero point

/-- The complementary rootless determinant class has a four-cycle on the
    four three-torsion directions and a nonzero actual matrix trace. -/
theorem rootless_mod_two_actual_matrix_trace_nonzero
    (p : ℕ) [Fact p.Prime] (large : 3 < p)
    (modTwo : p % 3 = 2)
    (a b : ℤ)
    (nonsingularBase : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingularK : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (noRoot : ∀ x : ZMod p,
      (hostPsi3 (a : ZMod p) (b : ZMod p)).eval x ≠ 0) :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point 3) ≃ₗ[ZMod 3]
          (Fin 2 → ZMod 3),
      ∃ M : Matrix (Fin 2) (Fin 2) (ZMod 3),
      (∀ point,
        coordinates
          (Cryptopals.SchoofFrobeniusMatrix.curveTorsionFrobenius
            (K := K) p a b 3 point) = M *ᵥ coordinates point) ∧
      M.det = (p : ZMod 3) ∧ M.trace ≠ 0 ∧
      Cryptopals.SEAThreeProjective.fixedCount
        (M 0 0) (M 0 1) (M 1 0) (M 1 1) 2 = 0 := by
  obtain ⟨coordinates, M, represents, detM, noFixed⟩ :=
    rootless_actual_matrix_no_fixed_line
      p large a b nonsingularBase two three nonsingularK noRoot
  have pCast : (p : ZMod 3) = 2 := by
    apply ZMod.val_injective
    norm_num [ZMod.val_natCast, ZMod.val_two_eq_two_mod, modTwo]
  have detEntries : M 0 0 * M 1 1 - M 0 1 * M 1 0 = 2 := by
    rw [← matrix_det]
    exact detM.trans pCast
  obtain ⟨traceNe, squareNoFixed⟩ :=
    Cryptopals.SEAThreeProjective.determinant_two_without_fixed_line_has_nonzero_trace
      (M 0 0) (M 0 1) (M 1 0) (M 1 1) detEntries noFixed
  refine ⟨coordinates, M, represents, detM, ?_, squareNoFixed⟩
  simpa [Matrix.trace, Fin.sum_univ_two] using traceNe

end Cryptopals.SchoofPsi3Determinant3
