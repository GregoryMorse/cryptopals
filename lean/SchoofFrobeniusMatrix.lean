import SchoofOddTorsionGate
import Mathlib.LinearAlgebra.Matrix.Charpoly.Coeff
import Mathlib.FieldTheory.Finiteness
import Mathlib.LinearAlgebra.Dimension.Free
import Mathlib.Algebra.Module.Torsion.Basic
import Mathlib.Algebra.Module.ZMod

/-! The finite-dimensional algebraic core of Schoof's Frobenius equation.
    Geometric identification of curve torsion with a rank-two prime-field
    module and the determinant/trace formula remain separate obligations. -/
namespace Cryptopals.SchoofFrobeniusMatrix

open Matrix Polynomial

local instance torsionZModModule (ell : ℕ)
    {G : Type*} [AddCommGroup G] :
    Module (ZMod ell) (AddSubgroup.torsionBy G ell) :=
  AddSubgroup.torsionBy.zmodModule

/-- Every additive endomorphism preserves the `ell`-torsion kernel. -/
def restrictEndomorphismToTorsion
    (ell : ℕ) {G : Type*} [AddCommGroup G]
    (f : G →+ G) :
    (AddSubgroup.torsionBy G ell) →+
      (AddSubgroup.torsionBy G ell) where
  toFun point := ⟨f point, by
    rw [AddSubgroup.torsionBy.nsmul_iff]
    have killed : ell • (point : G) = 0 :=
      AddSubgroup.torsionBy.nsmul_iff.mp point.property
    rw [← map_nsmul, killed, map_zero]⟩
  map_zero' := by
    apply Subtype.ext
    exact map_zero f
  map_add' left right := by
    apply Subtype.ext
    exact map_add f (left : G) (right : G)

/-- The restricted endomorphism is automatically linear over `ZMod ell`.
    This supplies the matrix model with the actual group Frobenius, rather
    than a separately postulated linear transformation. -/
def linearTorsionEndomorphism
    (ell : ℕ) {G : Type*} [AddCommGroup G]
    (f : G →+ G) :
    (AddSubgroup.torsionBy G ell) →ₗ[ZMod ell]
      (AddSubgroup.torsionBy G ell) :=
  (restrictEndomorphismToTorsion ell f).toZModLinearMap ell

@[simp]
theorem linearTorsionEndomorphism_apply
    (ell : ℕ) {G : Type*} [AddCommGroup G]
    (f : G →+ G) (point : AddSubgroup.torsionBy G ell) :
    ((linearTorsionEndomorphism ell f point :
      AddSubgroup.torsionBy G ell) : G) = f point := rfl

/-- The coordinate-power Frobenius of the actual integer-defined short
    curve, restricted to Mathlib's canonical `ell`-torsion subgroup and
    made linear over `ZMod ell`. -/
noncomputable def curveTorsionFrobenius
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (ell : ℕ) :
    (AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).Point ell) →ₗ[ZMod ell]
      (AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).Point ell) :=
  linearTorsionEndomorphism ell
    (Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
      (K := K) a b p)

@[simp]
theorem curveTorsionFrobenius_apply
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (ell : ℕ)
    (point : AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).Point ell) :
    ((curveTorsionFrobenius p a b ell point :
      AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point ell) :
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point) =
      Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
        (K := K) a b p point := rfl

/-- The geometric count of `ell²-1` nonidentity torsion points is exactly
    the `ell²` cardinality of Mathlib's canonical torsion subgroup. -/
theorem torsion_card_of_nonzero_count
    (ell : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G]
    (finite : ({point : G | point ≠ 0 ∧ ell • point = 0} : Set G).Finite)
    (count : ({point : G | point ≠ 0 ∧ ell • point = 0} : Set G).ncard =
      ell ^ 2 - 1) :
    Nat.card (AddSubgroup.torsionBy G ell) = ell ^ 2 := by
  let nonzero : Set G := {point | point ≠ 0 ∧ ell • point = 0}
  let full : Set G := {point | ell • point = 0}
  have fullEq : full = insert 0 nonzero := by
    ext point
    simp only [full, nonzero, Set.mem_ofPred_eq, Set.mem_insert_iff]
    constructor
    · intro killed
      by_cases zero : point = 0
      · exact Or.inl zero
      · exact Or.inr ⟨zero, killed⟩
    · rintro (rfl | ⟨_, killed⟩)
      · simp
      · exact killed
  have absent : (0 : G) ∉ nonzero := by simp [nonzero]
  have fullCard : full.ncard = ell ^ 2 := by
    rw [fullEq, Set.ncard_insert_of_notMem absent finite, count]
    have positive : 0 < ell ^ 2 := pow_pos (Fact.out : Nat.Prime ell).pos _
    omega
  have equivalent : (AddSubgroup.torsionBy G ell) ≃ full :=
    Equiv.subtypeEquiv (Equiv.refl G) (by
      intro point
      simp [full])
  exact (Nat.card_congr equivalent).trans fullCard

/-- A finite `ell`-torsion module with exactly `ell²` elements has the
    required rank-two coordinates. Thus the basis need not be supplied
    separately once the geometric torsion-cardinality theorem is proved. -/
theorem rank_two_coordinates_of_card
    (ell : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G] [Fintype G]
    (card : Fintype.card G = ell ^ 2) :
    Nonempty (G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell)) := by
  have rankPower :
      ell ^ Module.finrank (ZMod ell) G = ell ^ 2 := by
    simpa [ZMod.card, card] using
      (Module.card_eq_pow_finrank (K := ZMod ell) (V := G)).symm
  have rank : Module.finrank (ZMod ell) G = 2 :=
    Nat.pow_right_injective (Fact.out : Nat.Prime ell).two_le rankPower
  have targetRank :
      Module.finrank (ZMod ell) (Fin 2 → ZMod ell) = 2 := by
    simp [Module.finrank_fintype_fun_eq_card]
  exact FiniteDimensional.nonempty_linearEquiv_of_finrank_eq
    (rank.trans targetRank.symm)

-- The proof needs local finite typeclass instances; the style suggestion to
-- replace `haveI`/`letI` with ordinary binders does not apply to them.
set_option linter.style.haveILetI false

/-- The precise geometric count of nonzero torsion points builds a genuine
    two-dimensional `ZMod ell` coordinate system on the canonical torsion
    subgroup. Finiteness is inherited from the nonzero point set. -/
theorem torsion_coordinates_of_nonzero_count
    (ell : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G]
    (finite : ({point : G | point ≠ 0 ∧ ell • point = 0} : Set G).Finite)
    (count : ({point : G | point ≠ 0 ∧ ell • point = 0} : Set G).ncard =
      ell ^ 2 - 1) :
    Nonempty ((AddSubgroup.torsionBy G ell) ≃ₗ[ZMod ell]
      (Fin 2 → ZMod ell)) := by
  classical
  let nonzero : Set G := {point | point ≠ 0 ∧ ell • point = 0}
  let full : Set G := {point | ell • point = 0}
  have fullEq : full = insert 0 nonzero := by
    ext point
    simp only [full, nonzero, Set.mem_ofPred_eq, Set.mem_insert_iff]
    constructor
    · intro killed
      by_cases zero : point = 0
      · exact Or.inl zero
      · exact Or.inr ⟨zero, killed⟩
    · rintro (rfl | ⟨_, killed⟩)
      · simp
      · exact killed
  have finiteFull : full.Finite := by
    rw [fullEq]
    exact finite.insert 0
  have equivalent : (AddSubgroup.torsionBy G ell) ≃ full :=
    Equiv.subtypeEquiv (Equiv.refl G) (by
      intro point
      simp [full])
  haveI : Finite full := finiteFull.to_subtype
  haveI : Finite (AddSubgroup.torsionBy G ell) :=
    Finite.of_equiv _ equivalent.symm
  letI : Fintype (AddSubgroup.torsionBy G ell) := Fintype.ofFinite _
  apply rank_two_coordinates_of_card ell
  simpa only [Nat.card_eq_fintype_card] using
    (torsion_card_of_nonzero_count ell finite count)

set_option linter.style.haveILetI true

/-- For the actual short curve, the two remaining higher-prime geometric
    facts (division-polynomial vanishing and `ell²-1` nonzero torsion)
    construct the canonical rank-two torsion coordinates. -/
theorem curve_torsion_coordinates_of_vanishing_and_count
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    (ell : ℕ) [Fact (Nat.Prime ell)]
    (odd : Odd ell) (large : 2 < ell)
    (primeToField : (ell : ZMod p) ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (count : ({point : (Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point |
        point ≠ 0 ∧ ell • point = 0} : Set _).ncard = ell ^ 2 - 1)
    (vanishes : ∀ point : (Cryptopals.QuadraticTwistCount.shortCurve
      (a : K) (b : K)).Point,
      point ≠ 0 → ell • point = 0 →
        ((Cryptopals.SchoofTorsionRing.shortCurve (a : K) (b : K)).preΨ
          (ell : ℤ)).eval
          (Cryptopals.SchoofTorsionFibers.xCoord
            (a : K) (b : K) point) = 0) :
    Nonempty ((AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point ell) ≃ₗ[ZMod ell]
      (Fin 2 → ZMod ell)) := by
  have ha : (algebraMap (ZMod p) K) (a : ZMod p) = (a : K) := by
    exact map_intCast (algebraMap (ZMod p) K) a
  have hb : (algebraMap (ZMod p) K) (b : ZMod p) = (b : K) := by
    exact map_intCast (algebraMap (ZMod p) K) b
  have nonzero :
      ((Cryptopals.SchoofTorsionRing.shortCurve
        (a : K) (b : K)).preΨ (ell : ℤ)) ≠ 0 := by
    simpa only [ha, hb] using
      (Cryptopals.SchoofOddTorsionGate.odd_extension_polynomial_nonzero
        p a b ell odd large primeToField (K := K))
  have finite :=
    Cryptopals.SchoofTorsionFibers.torsion_finite_of_polynomial_vanishing
      (a : K) (b : K) ell
      ((Cryptopals.SchoofTorsionRing.shortCurve
        (a : K) (b : K)).preΨ (ell : ℤ)) nonzero vanishes
  exact torsion_coordinates_of_nonzero_count ell finite count

/-- The proved four-root/eight-point geometry already closes the rank-two
    basis construction unconditionally for the first odd Schoof prime. -/
theorem curve_three_torsion_coordinates
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    (large : 3 < p)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K]
    [(Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic] :
    Nonempty ((AddSubgroup.torsionBy
      (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).Point (3 : ℕ)) ≃ₗ[ZMod 3]
      (Fin 2 → ZMod 3)) := by
  have ha : (algebraMap (ZMod p) K) (a : ZMod p) = (a : K) := by
    exact map_intCast (algebraMap (ZMod p) K) a
  have hb : (algebraMap (ZMod p) K) (b : ZMod p) = (b : K) := by
    exact map_intCast (algebraMap (ZMod p) K) b
  have ellipticMapped : (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).IsElliptic := by
    simpa only [ha, hb] using
      (inferInstance : (Cryptopals.QuadraticTwistCount.shortCurve
        (a : K) (b : K)).IsElliptic)
  let finite := @Cryptopals.SchoofPsi3TorsionCount.psi3_nonzero_torsion_finite
    p _ a b large nonsingular K _ _ _ _ ellipticMapped
  have count : ({point : (Cryptopals.QuadraticTwistCount.shortCurve
      ((algebraMap (ZMod p) K) (a : ZMod p))
      ((algebraMap (ZMod p) K) (b : ZMod p))).Point |
        point ≠ 0 ∧ 3 • point = 0} : Set _).ncard = 3 ^ 2 - 1 := by
    rw [Set.ncard_eq_toFinset_card _ finite]
    simpa [finite] using
      (Cryptopals.SchoofPsi3TorsionCount.psi3_nonzero_torsion_card_eight
        p a b large nonsingular (K := K))
  have coordinates := torsion_coordinates_of_nonzero_count 3 finite count
  rw [ha, hb] at coordinates
  exact coordinates

/-- The first odd Schoof branch has an actual two-dimensional Frobenius
    matrix on the proved nine-point geometric kernel. Its determinant and
    trace still require their curve-theoretic identifications. -/
theorem curve_three_torsion_frobenius_matrix
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    (large : 3 < p)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point (3 : ℕ)) ≃ₗ[ZMod 3]
          (Fin 2 → ZMod 3),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 3),
        ∀ point,
          coordinates (curveTorsionFrobenius p a b 3 point) =
            matrix *ᵥ coordinates point := by
  obtain ⟨coordinates⟩ :=
    curve_three_torsion_coordinates p a b large nonsingular (K := K)
  let f := curveTorsionFrobenius (K := K) p a b 3
  let matrix : Matrix (Fin 2) (Fin 2) (ZMod 3) :=
    LinearMap.toMatrix'
      (coordinates.toLinearMap.comp (f.comp coordinates.symm.toLinearMap))
  refine ⟨coordinates, matrix, ?_⟩
  intro point
  unfold matrix
  rw [LinearMap.toMatrix'_mulVec]
  simp [f]

/-- Choose coordinates from the proved cardinality theorem. The choice is
    computationally irrelevant: matrix trace and determinant are invariant
    under change of basis. -/
noncomputable def coordinatesOfCard
    (ell : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G] [Fintype G]
    (card : Fintype.card G = ell ^ 2) :
    G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell) :=
  Classical.choice (rank_two_coordinates_of_card ell card)

/-- The matrix of any endomorphism in the automatically selected torsion
    coordinates. No matrix-representation premise is needed. -/
noncomputable def matrixOfEndomorphism
    (ell : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G] [Fintype G]
    (card : Fintype.card G = ell ^ 2)
    (f : G →ₗ[ZMod ell] G) :
    Matrix (Fin 2) (Fin 2) (ZMod ell) :=
  LinearMap.toMatrix'
    ((coordinatesOfCard ell card).toLinearMap.comp
      (f.comp (coordinatesOfCard ell card).symm.toLinearMap))

theorem matrixOfEndomorphism_represents
    (ell : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G] [Fintype G]
    (card : Fintype.card G = ell ^ 2)
    (f : G →ₗ[ZMod ell] G) (point : G) :
    coordinatesOfCard ell card (f point) =
      matrixOfEndomorphism ell card f *ᵥ
        coordinatesOfCard ell card point := by
  unfold matrixOfEndomorphism
  rw [LinearMap.toMatrix'_mulVec]
  simp

/-- An injective action on a two-dimensional torsion module has an
    invertible matrix; in particular its determinant cannot vanish. -/
theorem determinant_nonzero_of_injective_representation
    (ell : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (f : G →ₗ[ZMod ell] G) (injective : Function.Injective f)
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (represents : ∀ point : G,
      coordinates (f point) = M *ᵥ coordinates point) :
    M.det ≠ 0 := by
  have injectiveVector : Function.Injective M.mulVec := by
    intro x y equal
    have hx := represents (coordinates.symm x)
    have hy := represents (coordinates.symm y)
    simp only [LinearEquiv.apply_symm_apply] at hx hy
    have same : f (coordinates.symm x) = f (coordinates.symm y) :=
      coordinates.injective (hx.trans (equal.trans hy.symm))
    simpa using congrArg coordinates (injective same)
  have unit : IsUnit M := Matrix.mulVec_injective_iff_isUnit.mp injectiveVector
  exact ((M.isUnit_iff_isUnit_det.mp unit)).ne_zero

/-- For the actual nine-point three-torsion kernel, Frobenius has an
    invertible two-dimensional matrix. This proves its determinant is
    nonzero, although the sharper equality `det = p mod 3` is still open. -/
theorem curve_three_torsion_frobenius_matrix_det_nonzero
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    (large : 3 < p)
    (nonsingular : 4 * (a : ZMod p) ^ 3 +
      27 * (b : ZMod p) ^ 2 ≠ 0)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic] :
    ∃ coordinates :
        (AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point (3 : ℕ)) ≃ₗ[ZMod 3]
          (Fin 2 → ZMod 3),
      ∃ matrix : Matrix (Fin 2) (Fin 2) (ZMod 3),
        (∀ point,
          coordinates (curveTorsionFrobenius p a b 3 point) =
            matrix *ᵥ coordinates point) ∧
        matrix.det ≠ 0 := by
  obtain ⟨coordinates, matrix, represents⟩ :=
    curve_three_torsion_frobenius_matrix p a b large nonsingular (K := K)
  have injective : Function.Injective
      (curveTorsionFrobenius (K := K) p a b 3) := by
    intro x y equal
    apply Subtype.ext
    apply Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_injective
      (K := K) a b p
    have underlying := congrArg
      (fun point : AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point (3 : ℕ) =>
        (point : (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point)) equal
    simpa only [curveTorsionFrobenius_apply] using underlying
  refine ⟨coordinates, matrix, represents, ?_⟩
  exact determinant_nonzero_of_injective_representation
    3 coordinates (curveTorsionFrobenius (K := K) p a b 3)
    injective matrix represents

/-- The coordinate alternating form on a rank-two auxiliary-prime module. -/
def coordinatePairing (ell : ℕ)
    (v w : Fin 2 → ZMod ell) : ZMod ell :=
  v 0 * w 1 - v 1 * w 0

/-- Every two-dimensional linear map scales the coordinate alternating
    form by its determinant. This is the algebraic content of the Weil-pairing
    determinant argument, independent of elliptic-curve geometry. -/
theorem coordinatePairing_matrix (ell : ℕ)
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (v w : Fin 2 → ZMod ell) :
    coordinatePairing ell (M *ᵥ v) (M *ᵥ w) =
      M.det * coordinatePairing ell v w := by
  simp only [coordinatePairing, Matrix.mulVec, dotProduct,
    Fin.sum_univ_two, Matrix.det_fin_two]
  ring

/-- A multiplier for the canonical rank-two alternating form is necessarily
    the matrix determinant. Thus the missing curve-theoretic input is exactly
    Frobenius scaling of the pairing by `p`, rather than a matrix identity. -/
theorem determinant_of_pairing_multiplier (ell p : ℕ)
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (scales : ∀ v w : Fin 2 → ZMod ell,
      coordinatePairing ell (M *ᵥ v) (M *ᵥ w) =
        (p : ZMod ell) * coordinatePairing ell v w) :
    M.det = (p : ZMod ell) := by
  let e₀ : Fin 2 → ZMod ell := ![1, 0]
  let e₁ : Fin 2 → ZMod ell := ![0, 1]
  have h := (coordinatePairing_matrix ell M e₀ e₁).symm.trans
    (scales e₀ e₁)
  simpa [coordinatePairing, e₀, e₁] using h

/-- It suffices to evaluate the transformed pairing on one ordered basis;
    the full two-variable scaling law is stronger than the determinant
    computation actually needs. -/
theorem determinant_eq_pairing_on_basis (ell : ℕ)
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell)) :
    M.det = coordinatePairing ell
      (M *ᵥ ![(1 : ZMod ell), 0])
      (M *ᵥ ![(0 : ZMod ell), 1]) := by
  simpa [coordinatePairing] using
    (coordinatePairing_matrix ell M
      ![(1 : ZMod ell), 0] ![(0 : ZMod ell), 1]).symm

/-- The geometric determinant gate can be checked on the Frobenius images
    of just two independent torsion points, selected by the coordinates. -/
theorem determinant_of_torsion_basis_pairing
    (ell p : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (frobenius : G →ₗ[ZMod ell] G)
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (represents : ∀ point : G,
      coordinates (frobenius point) = M *ᵥ coordinates point)
    (basisScaling :
      coordinatePairing ell
          (coordinates (frobenius
            (coordinates.symm ![(1 : ZMod ell), 0])))
          (coordinates (frobenius
            (coordinates.symm ![(0 : ZMod ell), 1]))) =
        (p : ZMod ell)) :
    M.det = (p : ZMod ell) := by
  rw [determinant_eq_pairing_on_basis ell M]
  simpa only [represents, LinearEquiv.apply_symm_apply] using basisScaling

/-- If an endomorphism of a genuine rank-two torsion module scales the
    transported alternating pairing by `p`, its representing matrix has the
    determinant required by Schoof. The scaling law is the sole geometric
    hypothesis, and the coordinate representation is checked pointwise. -/
theorem determinant_of_torsion_pairing_scaling
    (ell p : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (frobenius : G →ₗ[ZMod ell] G)
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (represents : ∀ point : G,
      coordinates (frobenius point) = M *ᵥ coordinates point)
    (scales : ∀ x y : G,
      coordinatePairing ell (coordinates (frobenius x))
          (coordinates (frobenius y)) =
        (p : ZMod ell) *
          coordinatePairing ell (coordinates x) (coordinates y)) :
    M.det = (p : ZMod ell) := by
  apply determinant_of_pairing_multiplier ell p M
  intro v w
  have h := scales (coordinates.symm v) (coordinates.symm w)
  simpa only [represents, LinearEquiv.apply_symm_apply] using h

/-- For the actual nine-point geometric three-torsion kernel, it is enough
    to establish one pairing equation on the Frobenius images of two basis
    points to identify its matrix determinant with `p mod 3`. The basis
    exists unconditionally above; this theorem exposes only the remaining
    curve-theoretic pairing equation. -/
theorem curve_three_torsion_determinant_of_basis_pairing
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (coordinates :
      (AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point (3 : ℕ)) ≃ₗ[ZMod 3]
        (Fin 2 → ZMod 3))
    (basisScaling :
      coordinatePairing 3
          (coordinates (curveTorsionFrobenius p a b 3
            (coordinates.symm ![(1 : ZMod 3), 0])))
          (coordinates (curveTorsionFrobenius p a b 3
            (coordinates.symm ![(0 : ZMod 3), 1]))) =
        (p : ZMod 3)) :
    ∃ M : Matrix (Fin 2) (Fin 2) (ZMod 3),
      (∀ point,
        coordinates (curveTorsionFrobenius p a b 3 point) =
          M *ᵥ coordinates point) ∧
      M.det = (p : ZMod 3) := by
  let frobenius := curveTorsionFrobenius (K := K) p a b 3
  let M : Matrix (Fin 2) (Fin 2) (ZMod 3) :=
    LinearMap.toMatrix'
      (coordinates.toLinearMap.comp
        (frobenius.comp coordinates.symm.toLinearMap))
  have represents : ∀ point,
      coordinates (frobenius point) = M *ᵥ coordinates point := by
    intro point
    unfold M
    rw [LinearMap.toMatrix'_mulVec]
    simp [frobenius]
  refine ⟨M, represents, ?_⟩
  exact determinant_of_torsion_basis_pairing 3 p coordinates
    frobenius M represents basisScaling

/-- Cayley--Hamilton in the exact rank-two auxiliary-prime module used by
    Schoof: Frobenius squared minus its linear trace times Frobenius plus
    its determinant times the identity vanishes. -/
theorem rank_two_characteristic_equation (ell : ℕ)
    [Fact (Nat.Prime ell)]
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell)) :
    M ^ 2 - M.trace • M + M.det • 1 = 0 := by
  have h := Matrix.aeval_self_charpoly M
  rw [Matrix.charpoly_fin_two] at h
  simpa [map_add, map_sub, map_mul, map_pow, Polynomial.aeval_X,
    Polynomial.aeval_C, Algebra.algebraMap_eq_smul_one, pow_two,
    smul_mul_assoc] using h

/-- Applied to an arbitrary torsion-coordinate vector, the matrix identity
    has exactly the point-equation shape tested by the Schoof trace scan. -/
theorem rank_two_trace_scan_equation (ell : ℕ)
    [Fact (Nat.Prime ell)]
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (v : Fin 2 → ZMod ell) :
    M *ᵥ (M *ᵥ v) + M.det • v = M.trace • (M *ᵥ v) := by
  have h := congrArg
    (fun A : Matrix (Fin 2) (Fin 2) (ZMod ell) => A *ᵥ v)
    (rank_two_characteristic_equation ell M)
  simp only [sub_mulVec, add_mulVec, smul_mulVec, one_mulVec,
    zero_mulVec, pow_two] at h
  rw [← mulVec_mulVec] at h
  apply sub_eq_zero.mp
  convert h using 1; abel

/-- Transfer the matrix equation through a genuine rank-two torsion basis.
    A future geometric proof must furnish this basis and identify the
    concrete Frobenius determinant and trace; neither is assumed here as
    an unexplained point equation. -/
theorem trace_scan_of_rank_two_representation
    (ell p t : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (frobenius : G →ₗ[ZMod ell] G)
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (represents : ∀ point : G,
      coordinates (frobenius point) = M *ᵥ coordinates point)
    (determinant : M.det = (p : ZMod ell))
    (trace : M.trace = (t : ZMod ell))
    (point : G) :
    frobenius (frobenius point) + p • point =
      t • frobenius point := by
  apply coordinates.injective
  have equation := rank_two_trace_scan_equation ell M (coordinates point)
  rw [determinant, trace] at equation
  simpa only [map_add, map_nsmul, represents,
    Nat.cast_smul_eq_nsmul] using equation

/-- The rank-two trace scan can use a geometric pairing-scaling law in
    place of an unexplained determinant premise. The remaining trace
    identification with the integer point count is stated separately. -/
theorem trace_scan_of_torsion_pairing_scaling
    (ell p t : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (frobenius : G →ₗ[ZMod ell] G)
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (represents : ∀ point : G,
      coordinates (frobenius point) = M *ᵥ coordinates point)
    (scales : ∀ x y : G,
      coordinatePairing ell (coordinates (frobenius x))
          (coordinates (frobenius y)) =
        (p : ZMod ell) *
          coordinatePairing ell (coordinates x) (coordinates y))
    (trace : M.trace = (t : ZMod ell))
    (point : G) :
    frobenius (frobenius point) + p • point =
      t • frobenius point := by
  exact trace_scan_of_rank_two_representation ell p t
    coordinates frobenius M represents
    (determinant_of_torsion_pairing_scaling
      ell p coordinates frobenius M represents scales)
    trace point

/-- The actual three-torsion Frobenius has a canonical trace residue once
    the single basis-pair determinant equation is established. Every
    three-torsion point then satisfies Schoof's characteristic test with
    that residue. Identifying this residue with `p+1-#E(F_p)` remains a
    separate geometric counting theorem. -/
theorem curve_three_torsion_trace_residue_of_basis_pairing
    (p : ℕ) [Fact (Nat.Prime p)] (a b : ℤ)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod p) K] [CharP K p]
    [(Cryptopals.QuadraticTwistCount.shortCurve (a : K) (b : K)).IsElliptic]
    (coordinates :
      (AddSubgroup.torsionBy
        (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point (3 : ℕ)) ≃ₗ[ZMod 3]
        (Fin 2 → ZMod 3))
    (basisScaling :
      coordinatePairing 3
          (coordinates (curveTorsionFrobenius p a b 3
            (coordinates.symm ![(1 : ZMod 3), 0])))
          (coordinates (curveTorsionFrobenius p a b 3
            (coordinates.symm ![(0 : ZMod 3), 1]))) =
        (p : ZMod 3)) :
    ∃ t : ℕ, t < 3 ∧
      ∀ point : AddSubgroup.torsionBy
          (Cryptopals.QuadraticTwistCount.shortCurve
            (a : K) (b : K)).Point (3 : ℕ),
        curveTorsionFrobenius p a b 3
            (curveTorsionFrobenius p a b 3 point) +
          p • point =
        t • curveTorsionFrobenius p a b 3 point := by
  obtain ⟨M, represents, determinant⟩ :=
    curve_three_torsion_determinant_of_basis_pairing
      (K := K) p a b coordinates basisScaling
  refine ⟨M.trace.val, ZMod.val_lt _, ?_⟩
  intro point
  exact trace_scan_of_rank_two_representation 3 p M.trace.val
    coordinates (curveTorsionFrobenius (K := K) p a b 3)
    M represents determinant (ZMod.natCast_zmod_val M.trace).symm point

/-- With an injective Frobenius and a nonzero torsion point, the rank-two
    matrix equation identifies the host's sole possible residue. The
    `ell`-torsion order is derived from the prime-field module structure. -/
theorem unique_trace_residue_of_rank_two_representation
    (ell p t candidate : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (frobenius : G →ₗ[ZMod ell] G)
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (represents : ∀ point : G,
      coordinates (frobenius point) = M *ᵥ coordinates point)
    (determinant : M.det = (p : ZMod ell))
    (primeToAux : (p : ZMod ell) ≠ 0)
    (trace : M.trace = (t : ZMod ell))
    (point : G) (pointNonzero : point ≠ 0)
    (actualBound : t < ell) (candidateBound : candidate < ell)
    (candidateEquation :
      frobenius (frobenius point) + p • point =
        candidate • frobenius point) :
    candidate = t := by
  have invertible : IsUnit M :=
    M.isUnit_iff_isUnit_det.mpr
      (isUnit_iff_ne_zero.mpr (determinant ▸ primeToAux))
  have injectiveVector : Function.Injective M.mulVec :=
    Matrix.mulVec_injective_iff.mpr
      (Matrix.linearIndependent_cols_of_isUnit invertible)
  have injective : Function.Injective frobenius := by
    intro x y equal
    apply coordinates.injective
    apply injectiveVector
    rw [← represents x, ← represents y]
    exact congrArg coordinates equal
  have imageNonzero : frobenius point ≠ 0 := by
    intro zero
    exact pointNonzero (injective (by simpa using zero))
  have killed : ell • frobenius point = 0 := by
    rw [← Nat.cast_smul_eq_nsmul (ZMod ell)]
    simp
  have order : addOrderOf (frobenius point) = ell :=
    addOrderOf_eq_prime killed imageNonzero
  exact Cryptopals.SchoofTraceCRT.torsion_trace_residue_unique
    ell p candidate t point (frobenius point)
    (frobenius (frobenius point)) order candidateBound actualBound
    candidateEquation
    (trace_scan_of_rank_two_representation ell p t coordinates
      frobenius M represents determinant trace point)

/-- The finite torsion count constructs both the coordinates and the
    Frobenius matrix. Only the geometric determinant and trace formulas
    remain as premises of the true Schoof characteristic equation. -/
theorem trace_scan_of_card_and_matrix_invariants
    (ell p t : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G] [Fintype G]
    (card : Fintype.card G = ell ^ 2)
    (frobenius : G →ₗ[ZMod ell] G)
    (determinant : (matrixOfEndomorphism ell card frobenius).det =
      (p : ZMod ell))
    (trace : (matrixOfEndomorphism ell card frobenius).trace =
      (t : ZMod ell))
    (point : G) :
    frobenius (frobenius point) + p • point =
      t • frobenius point := by
  exact trace_scan_of_rank_two_representation ell p t
    (coordinatesOfCard ell card) frobenius
    (matrixOfEndomorphism ell card frobenius)
    (matrixOfEndomorphism_represents ell card frobenius)
    determinant trace point

/-- From the actual `ell²` count and geometric determinant/trace formulas,
    a nonzero torsion point determines the unique residue accepted by the
    host scan. No basis, matrix-representation, or injectivity assumption
    is exposed to the caller. -/
theorem unique_trace_residue_of_card_and_matrix_invariants
    (ell p t candidate : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G] [Fintype G]
    (card : Fintype.card G = ell ^ 2)
    (frobenius : G →ₗ[ZMod ell] G)
    (determinant : (matrixOfEndomorphism ell card frobenius).det =
      (p : ZMod ell))
    (primeToAux : (p : ZMod ell) ≠ 0)
    (trace : (matrixOfEndomorphism ell card frobenius).trace =
      (t : ZMod ell))
    (point : G) (pointNonzero : point ≠ 0)
    (actualBound : t < ell) (candidateBound : candidate < ell)
    (candidateEquation :
      frobenius (frobenius point) + p • point =
        candidate • frobenius point) :
    candidate = t := by
  exact unique_trace_residue_of_rank_two_representation
    ell p t candidate (coordinatesOfCard ell card) frobenius
    (matrixOfEndomorphism ell card frobenius)
    (matrixOfEndomorphism_represents ell card frobenius)
    determinant primeToAux trace point pointNonzero
    actualBound candidateBound candidateEquation

/-- In rank two, the determinant of `1 - Frobenius` is precisely
    `1 - trace(Frobenius) + det(Frobenius)`. This isolates the point-count
    side of Schoof's trace law from the Weil-pairing determinant side. -/
theorem det_one_sub_rank_two {R : Type*} [CommRing R]
    (M : Matrix (Fin 2) (Fin 2) R) :
    (1 - M).det = 1 - M.trace + M.det := by
  simp [Matrix.det_fin_two, Matrix.trace, Fin.sum_univ_two,
    Matrix.sub_apply]
  ring

/-- If geometric fixed-point counting identifies `det(1 - π)` with the
    cardinality of the rational curve points, and the pairing identifies
    `det π` with the field cardinality, the matrix trace is the Schoof
    integer trace modulo the auxiliary prime. -/
theorem trace_of_frobenius_det_and_fixed_count
    (ell p pointCount : ℕ) [Fact (Nat.Prime ell)]
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (frobeniusDet : M.det = (p : ZMod ell))
    (fixedCount : (1 - M).det = (pointCount : ZMod ell)) :
    M.trace = (((p : ℤ) + 1 - pointCount : ℤ) : ZMod ell) := by
  have formula := det_one_sub_rank_two M
  rw [fixedCount, frobeniusDet] at formula
  push_cast
  linear_combination formula

/-- The two geometric identities (`det π = p` and rational fixed-point
    count `det(1-π) = #E(F_p)`) supply a canonical auxiliary-prime trace
    residue, and Cayley--Hamilton gives exactly the equation tested by the
    host scan on every torsion point. -/
theorem trace_scan_of_det_and_fixed_count
    (ell p pointCount : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (frobenius : G →ₗ[ZMod ell] G)
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (represents : ∀ point : G,
      coordinates (frobenius point) = M *ᵥ coordinates point)
    (frobeniusDet : M.det = (p : ZMod ell))
    (fixedCount : (1 - M).det = (pointCount : ZMod ell)) :
    ∃ t : ℕ, t < ell ∧
      (t : ZMod ell) = (((p : ℤ) + 1 - pointCount : ℤ) : ZMod ell) ∧
      ∀ point : G,
        frobenius (frobenius point) + p • point =
          t • frobenius point := by
  refine ⟨M.trace.val, ZMod.val_lt _, ?_, ?_⟩
  · rw [ZMod.natCast_zmod_val]
    exact trace_of_frobenius_det_and_fixed_count
      ell p pointCount M frobeniusDet fixedCount
  · intro point
    exact trace_scan_of_rank_two_representation
      ell p M.trace.val coordinates frobenius M represents
      frobeniusDet (ZMod.natCast_zmod_val M.trace).symm point

/-- A full `ell²` torsion count constructs the basis and matrix, so only
    the pairing determinant and rational fixed-point count remain as
    geometric inputs to the complete rank-two trace equation. -/
theorem trace_scan_of_card_det_and_fixed_count
    (ell p pointCount : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G] [Fintype G]
    (card : Fintype.card G = ell ^ 2)
    (frobenius : G →ₗ[ZMod ell] G)
    (frobeniusDet : (matrixOfEndomorphism ell card frobenius).det =
      (p : ZMod ell))
    (fixedCount : (1 - matrixOfEndomorphism ell card frobenius).det =
      (pointCount : ZMod ell)) :
    ∃ t : ℕ, t < ell ∧
      (t : ZMod ell) = (((p : ℤ) + 1 - pointCount : ℤ) : ZMod ell) ∧
      ∀ point : G,
        frobenius (frobenius point) + p • point =
          t • frobenius point := by
  exact trace_scan_of_det_and_fixed_count ell p pointCount
    (coordinatesOfCard ell card) frobenius
    (matrixOfEndomorphism ell card frobenius)
    (matrixOfEndomorphism_represents ell card frobenius)
    frobeniusDet fixedCount

/-- Under the two explicit geometric identities, a nonzero torsion point
    cannot accept any wrong bounded residue in the Schoof trace scan. -/
theorem unique_trace_residue_of_card_det_and_fixed_count
    (ell p pointCount candidate : ℕ) [Fact (Nat.Prime ell)]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G] [Fintype G]
    (card : Fintype.card G = ell ^ 2)
    (frobenius : G →ₗ[ZMod ell] G)
    (frobeniusDet : (matrixOfEndomorphism ell card frobenius).det =
      (p : ZMod ell))
    (primeToAux : (p : ZMod ell) ≠ 0)
    (fixedCount : (1 - matrixOfEndomorphism ell card frobenius).det =
      (pointCount : ZMod ell))
    (point : G) (pointNonzero : point ≠ 0)
    (candidateBound : candidate < ell)
    (candidateEquation :
      frobenius (frobenius point) + p • point =
        candidate • frobenius point) :
    (candidate : ZMod ell) =
      (((p : ℤ) + 1 - pointCount : ℤ) : ZMod ell) := by
  let M := matrixOfEndomorphism ell card frobenius
  have traceFormula : M.trace =
      (((p : ℤ) + 1 - pointCount : ℤ) : ZMod ell) :=
    trace_of_frobenius_det_and_fixed_count
      ell p pointCount M frobeniusDet fixedCount
  have equal := unique_trace_residue_of_card_and_matrix_invariants
    ell p M.trace.val candidate card frobenius
    frobeniusDet primeToAux
    (ZMod.natCast_zmod_val M.trace).symm
    point pointNonzero (ZMod.val_lt _) candidateBound
    candidateEquation
  rw [equal, ZMod.natCast_zmod_val]
  exact traceFormula

/-- Use the proved prime-field/geometric fixed-point equivalence to replace
    the abstract fixed-point cardinality in the determinant premise by the
    actual curve order. Only the determinant-degree law and the pairing law
    are geometric inputs here. -/
theorem trace_scan_of_geometric_fixed_count
    (ell p : ℕ) [Fact (Nat.Prime ell)] [Fact (Nat.Prime p)]
    (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    {G : Type*} [AddCommGroup G] [Module (ZMod ell) G]
    (coordinates : G ≃ₗ[ZMod ell] (Fin 2 → ZMod ell))
    (frobenius : G →ₗ[ZMod ell] G)
    (M : Matrix (Fin 2) (Fin 2) (ZMod ell))
    (represents : ∀ point : G,
      coordinates (frobenius point) = M *ᵥ coordinates point)
    (frobeniusDet : M.det = (p : ZMod ell))
    (fixedDegree : (1 - M).det =
      (Nat.card {point : (Cryptopals.QuadraticTwistCount.shortCurve
          (a : K) (b : K)).Point //
        Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius
          (K := K) a b p point = point} : ZMod ell)) :
    ∃ t : ℕ, t < ell ∧
      (t : ZMod ell) =
        (((p : ℤ) + 1 -
          Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
            (a : ZMod p) (b : ZMod p)).Point : ℤ) : ZMod ell) ∧
      ∀ point : G,
        frobenius (frobenius point) + p • point =
          t • frobenius point := by
  rw [Cryptopals.SchoofFrobeniusPoint.shortCurveFrobenius_fixed_card
    (K := K) a b p] at fixedDegree
  exact trace_scan_of_det_and_fixed_count ell p
    (Nat.card (Cryptopals.QuadraticTwistCount.shortCurve
      (a : ZMod p) (b : ZMod p)).Point)
    coordinates frobenius M represents frobeniusDet fixedDegree

end Cryptopals.SchoofFrobeniusMatrix
