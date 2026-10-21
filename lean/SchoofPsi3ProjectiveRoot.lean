import SchoofPsi3RootFrobenius
import SchoofFrobeniusMatrix
import Mathlib.LinearAlgebra.Projectivization.Basic

/-! Geometric compatibility of the ψ₃ root coordinate with the actual
    Frobenius endomorphism on the elliptic curve. -/
namespace Cryptopals.SchoofPsi3ProjectiveRoot

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers
open Cryptopals.SchoofFrobeniusPoint

local instance {G : Type*} [AddCommGroup G] :
    Module (ZMod 3) (AddSubgroup.torsionBy G 3) :=
  AddSubgroup.torsionBy.zmodModule

theorem three_torsion_projective_eq_iff_eq_or_neg
    {G : Type*} [AddCommGroup G]
    (v w : AddSubgroup.torsionBy G 3)
    (v_ne : v ≠ 0) (w_ne : w ≠ 0) :
    Projectivization.mk (ZMod 3) v v_ne =
        Projectivization.mk (ZMod 3) w w_ne ↔
      v = w ∨ v = -w := by
  rw [Projectivization.mk_eq_mk_iff']
  constructor
  · rintro ⟨scalar, equation⟩
    have allCases : ∀ t : ZMod 3, t = 0 ∨ t = 1 ∨ t = -1 := by decide
    have cases := allCases scalar
    rcases cases with zero | one | negOne
    · rw [zero, zero_smul] at equation
      exact False.elim (v_ne equation.symm)
    · left
      simpa [one] using equation.symm
    · right
      simpa [negOne] using equation.symm
  · rintro (same | opposite)
    · exact ⟨1, by simp [same]⟩
    · exact ⟨-1, by simp [opposite]⟩

theorem shortCurveFrobenius_xCoord_of_nonzero
    (p : ℕ) [Fact p.Prime] (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    (point : (shortCurve (a : K) (b : K)).Point)
    (nonzero : point ≠ 0) :
    xCoord (a : K) (b : K)
      (shortCurveFrobenius (K := K) a b p point) =
        (xCoord (a : K) (b : K) point) ^ p := by
  cases point with
  | zero => exact False.elim (nonzero rfl)
  | some x y proof =>
      obtain ⟨mappedProof, mapped⟩ :=
        shortCurveFrobenius_some (K := K) a b p x y proof
      rw [mapped]
      simp [xCoord, pointX, SchoofProjectiveGroup.groupAffine]

theorem three_torsion_projective_eq_iff_same_x
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (v w : AddSubgroup.torsionBy (shortCurve a b).Point 3)
    (v_ne : v ≠ 0) (w_ne : w ≠ 0) :
    Projectivization.mk (ZMod 3) v v_ne =
        Projectivization.mk (ZMod 3) w w_ne ↔
      xCoord a b (v : (shortCurve a b).Point) =
        xCoord a b (w : (shortCurve a b).Point) := by
  rw [three_torsion_projective_eq_iff_eq_or_neg v w v_ne w_ne]
  constructor
  · rintro (rfl | opposite)
    · rfl
    · have value := congrArg Subtype.val opposite
      change (v : (shortCurve a b).Point) =
        -(w : (shortCurve a b).Point) at value
      rw [value, xCoord_neg]
  · intro same
    have vPointNe : (v : (shortCurve a b).Point) ≠ 0 := by
      intro zero
      exact v_ne (Subtype.ext zero)
    have wPointNe : (w : (shortCurve a b).Point) ≠ 0 := by
      intro zero
      exact w_ne (Subtype.ext zero)
    rcases xCoord_fiber_eq_or_neg a b (v : (shortCurve a b).Point)
        (w : (shortCurve a b).Point) vPointNe wPointNe same with
      equal | opposite
    · exact Or.inl (Subtype.ext equal)
    · exact Or.inr (Subtype.ext opposite)

def projectiveXCoord
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic] :
    Projectivization (ZMod 3)
      (AddSubgroup.torsionBy (shortCurve a b).Point 3) → K :=
  Projectivization.lift (K := ZMod 3)
    (fun point => xCoord a b (point.1 : (shortCurve a b).Point))
    (by
      intro first second scalar equal
      have sameLine : Projectivization.mk (ZMod 3) first.1 first.2 =
          Projectivization.mk (ZMod 3) second.1 second.2 :=
        (Projectivization.mk_eq_mk_iff' (ZMod 3)
          first.1 second.1 first.2 second.2).mpr
          ⟨scalar, equal.symm⟩
      exact (three_torsion_projective_eq_iff_same_x
        a b first.1 second.1 first.2 second.2).mp sameLine)

@[simp]
theorem projectiveXCoord_mk
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : AddSubgroup.torsionBy (shortCurve a b).Point 3)
    (nonzero : point ≠ 0) :
    projectiveXCoord a b
      (Projectivization.mk (ZMod 3) point nonzero) =
        xCoord a b (point : (shortCurve a b).Point) := rfl

theorem projectiveXCoord_injective
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic] :
    Function.Injective (projectiveXCoord a b) := by
  intro first second equal
  induction first using Projectivization.ind with
  | h first firstNe =>
    induction second using Projectivization.ind with
    | h second secondNe =>
      change xCoord a b (first : (shortCurve a b).Point) =
        xCoord a b (second : (shortCurve a b).Point) at equal
      exact (three_torsion_projective_eq_iff_same_x
        a b first second firstNe secondNe).mpr equal

noncomputable def projectiveRoot
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0) :
    Projectivization (ZMod 3)
      (AddSubgroup.torsionBy (shortCurve a b).Point 3) ≃
        (SchoofTorsionRing.hostPsi3 a b).rootSet K := by
  have polynomialNe :=
    Cryptopals.SchoofPsi3RootFrobenius.hostPsi3_nonzero a b three
  let forward : Projectivization (ZMod 3)
      (AddSubgroup.torsionBy (shortCurve a b).Point 3) →
        (SchoofTorsionRing.hostPsi3 a b).rootSet K := fun line =>
    ⟨projectiveXCoord a b line, by
      induction line using Projectivization.ind with
      | h point pointNe =>
        rw [projectiveXCoord_mk]
        rcases point with ⟨underlying, property⟩
        cases underlying with
        | zero =>
            exact False.elim (pointNe (Subtype.ext rfl))
        | some x y proof =>
            have torsion : 3 •
                (WeierstrassCurve.Affine.Point.some x y proof :
                  (shortCurve a b).Point) = 0 :=
              AddSubgroup.torsionBy.nsmul_iff.mp property
            have root :=
              (SchoofProjectiveGroup.hostPsi3_root_iff_three_torsion_full
                a b x y proof two nonsingular).mpr torsion
            apply (Polynomial.mem_rootSet_of_ne polynomialNe).mpr
            simpa [Polynomial.aeval_def,
              xCoord, pointX, SchoofProjectiveGroup.groupAffine]
              using root⟩
  have injective : Function.Injective forward := by
    intro first second equal
    exact (projectiveXCoord_injective a b)
      (congrArg Subtype.val equal)
  have surjective : Function.Surjective forward := by
    intro root
    have rootEval : (SchoofTorsionRing.hostPsi3 a b).eval root.1 = 0 := by
      simpa [Polynomial.aeval_def] using
        (Polynomial.mem_rootSet_of_ne polynomialNe).mp root.2
    obtain ⟨y, positive, _, _, order, _, _⟩ :=
      Cryptopals.SchoofPsi3TorsionCount.psi3_root_two_order_three_points
        a b root.1 two nonsingular rootEval
    let point : (shortCurve a b).Point :=
      WeierstrassCurve.Affine.Point.some root.1 y positive
    have torsion : 3 • point = 0 := by
      rw [← order]
      exact addOrderOf_nsmul_eq_zero _
    let member : AddSubgroup.torsionBy (shortCurve a b).Point 3 :=
      ⟨point, AddSubgroup.torsionBy.nsmul_iff.mpr torsion⟩
    have memberNe : member ≠ 0 := by
      intro zero
      have pointZero : point = 0 := congrArg Subtype.val zero
      simp [point] at pointZero
    refine ⟨Projectivization.mk (ZMod 3) member memberNe, ?_⟩
    apply Subtype.ext
    simp [forward, projectiveXCoord, point, member,
      xCoord, pointX, SchoofProjectiveGroup.groupAffine]
  exact Equiv.ofBijective forward ⟨injective, surjective⟩

@[simp]
theorem projectiveRoot_mk_val
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingular : 4 * a ^ 3 + 27 * b ^ 2 ≠ 0)
    (point : AddSubgroup.torsionBy (shortCurve a b).Point 3)
    (nonzero : point ≠ 0) :
    ((projectiveRoot a b two three nonsingular
      (Projectivization.mk (ZMod 3) point nonzero) :
        (SchoofTorsionRing.hostPsi3 a b).rootSet K) : K) =
      xCoord a b (point : (shortCurve a b).Point) := rfl

noncomputable def projectiveFrobenius
    (p : ℕ) [Fact p.Prime] (a b : ℤ)
    {K : Type*} [Field K] [DecidableEq K] [CharP K p]
    [(shortCurve (a : K) (b : K)).IsElliptic] :
    Projectivization (ZMod 3)
      (AddSubgroup.torsionBy (shortCurve (a : K) (b : K)).Point 3) →
    Projectivization (ZMod 3)
      (AddSubgroup.torsionBy (shortCurve (a : K) (b : K)).Point 3) := by
  let f := SchoofFrobeniusMatrix.curveTorsionFrobenius
    (K := K) p a b 3
  have injective : Function.Injective f := by
    intro left right equal
    apply Subtype.ext
    apply shortCurveFrobenius_injective (K := K) a b p
    exact congrArg Subtype.val equal
  exact Projectivization.map f injective

theorem projectiveRoot_frobenius_equivariant
    (p : ℕ) [Fact p.Prime] (a b : ℤ)
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [CharP K p] [(shortCurve (a : K) (b : K)).IsElliptic]
    (two : (2 : K) ≠ 0) (three : (3 : K) ≠ 0)
    (nonsingular : 4 * (a : K) ^ 3 + 27 * (b : K) ^ 2 ≠ 0)
    (line : Projectivization (ZMod 3)
      (AddSubgroup.torsionBy (shortCurve (a : K) (b : K)).Point 3)) :
    projectiveRoot (a : K) (b : K) two three nonsingular
        (projectiveFrobenius (K := K) p a b line) =
      Cryptopals.SchoofPsi3RootFrobenius.rootFrobeniusPerm
        p a b three
        (projectiveRoot (a : K) (b : K) two three nonsingular line) := by
  induction line using Projectivization.ind with
  | h point pointNe =>
    apply Subtype.ext
    have pointNe' : (point : (shortCurve (a : K) (b : K)).Point) ≠ 0 := by
      intro zero
      exact pointNe (Subtype.ext zero)
    have coordinatePower :=
      shortCurveFrobenius_xCoord_of_nonzero
        p a b (point : (shortCurve (a : K) (b : K)).Point) pointNe'
    have mapped :
        ((projectiveRoot (a : K) (b : K) two three nonsingular
          (projectiveFrobenius (K := K) p a b
            (Projectivization.mk (ZMod 3) point pointNe)) :
              (SchoofTorsionRing.hostPsi3 (a : K) (b : K)).rootSet K) : K) =
        xCoord (a : K) (b : K)
          (SchoofFrobeniusMatrix.curveTorsionFrobenius p a b 3 point :
            (shortCurve (a : K) (b : K)).Point) := by
      rfl
    rw [mapped, SchoofFrobeniusMatrix.curveTorsionFrobenius_apply,
      coordinatePower]
    rw [Cryptopals.SchoofPsi3RootFrobenius.rootFrobeniusPerm_apply,
      projectiveRoot_mk_val]

end Cryptopals.SchoofPsi3ProjectiveRoot
