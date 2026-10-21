import SchoofPsi7Exceptional
import SchoofOddTorsionUpper
import Mathlib.FieldTheory.Separable
import SchoofFrobeniusMatrix

/-! Apply the complete seventh division law to the geometric torsion
    bound used in the odd-prime Schoof branch. -/

namespace Cryptopals.SchoofPsi7Count

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers
open Cryptopals.SchoofOddTorsionUpper

local instance torsionZModModule
    {G : Type*} [AddCommGroup G] :
    Module (ZMod 7) (AddSubgroup.torsionBy G 7) :=
  AddSubgroup.torsionBy.zmodModule

theorem seven_torsion_polynomial_vanishes
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0) :
    ∀ point : (shortCurve a b).Point,
      point ≠ 0 → 7 • point = 0 →
        ((shortCurve a b).preΨ (7 : ℤ)).eval
          (xCoord a b point) = 0 := by
  intro point nonzero torsion
  cases point with
  | zero => exact False.elim (nonzero rfl)
  | some x y onCurve =>
      have root :=
        (Cryptopals.SchoofPsi7Exceptional.psi7_root_iff_seven_torsion
          a b x y onCurve twoNonzero).mpr torsion
      simpa [xCoord, pointX,
        Cryptopals.SchoofProjectiveGroup.groupAffine,
        Cryptopals.QuadraticTwistCount.shortCurve,
        Cryptopals.SchoofTorsionRing.shortCurve] using root

/-- Algebraic closure supplies an ordinate for every seventh-division
    root. The complete root law makes that point genuine seven-torsion. -/
theorem seven_root_lifts_to_torsion
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    (a b x : K) [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (root : ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
      (7 : ℤ)).eval x = 0) :
    ∃ point : (shortCurve a b).Point,
      point ≠ 0 ∧ 7 • point = 0 ∧ xCoord a b point = x := by
  obtain ⟨y, square⟩ := IsAlgClosed.exists_pow_nat_eq
    (x ^ 3 + a * x + b) (by decide : 0 < 2)
  have equation : (shortCurve a b).Equation x y := by
    rw [(shortCurve a b).equation_iff]
    simpa [shortCurve] using square
  have onCurve : (shortCurve a b).Nonsingular x y :=
    (shortCurve a b).equation_iff_nonsingular.mp equation
  let point : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  refine ⟨point, WeierstrassCurve.Affine.Point.some_ne_zero onCurve, ?_, ?_⟩
  · exact (Cryptopals.SchoofPsi7Exceptional.psi7_root_iff_seven_torsion
      a b x y onCurve twoNonzero).mp root
  · simp [point, xCoord, pointX,
      Cryptopals.SchoofProjectiveGroup.groupAffine]

theorem seven_torsion_subgroup_card_le_fortynine
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (sevenNonzero : (7 : K) ≠ 0) :
    Nat.card (AddSubgroup.torsionBy (shortCurve a b).Point 7) ≤ 49 := by
  simpa using classical_odd_torsion_subgroup_card_le
    a b 7 (by decide) sevenNonzero
      (seven_torsion_polynomial_vanishes a b twoNonzero)

/-- Squarefreeness is exactly the remaining polynomial hypothesis for the
    full seven-torsion count: the completed root law supplies both
    directions of the point/root correspondence. -/
theorem seven_nonzero_torsion_card_fortyeight_of_squarefree
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (sevenNonzero : (7 : K) ≠ 0)
    (squarefree : Squarefree
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (7 : ℤ))) :
    ({point : (shortCurve a b).Point |
      point ≠ 0 ∧ 7 • point = 0} : Set _).ncard = 48 := by
  let psi := (Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (7 : ℤ)
  have nonzero : psi ≠ 0 :=
    (Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ_ne_zero
      (by exact_mod_cast sevenNonzero)
  have separable : psi.Separable :=
    PerfectField.separable_iff_squarefree.mpr squarefree
  have degree : psi.natDegree = 24 := by
    simpa [psi, show ¬ Even (7 : ℤ) by decide] using
      (WeierstrassCurve.natDegree_preΨ
        (W := Cryptopals.SchoofTorsionRing.shortCurve a b)
        (n := (7 : ℤ)) (by exact_mod_cast sevenNonzero))
  have rootsCard : Fintype.card (psi.rootSet K) = 24 := by
    exact ((Polynomial.card_rootSet_eq_natDegree_iff_of_splits
      nonzero (IsAlgClosed.splits _)).mpr separable).trans degree
  have rootFinite : (psi.rootSet K).Finite := by
    rw [Polynomial.rootSet_def]
    exact Finset.finite_toSet _
  let roots := rootFinite.toFinset
  have rootsCard' : roots.card = 24 := by
    rw [rootFinite.card_toFinset]
    exact rootsCard
  obtain ⟨finite, doubled⟩ :=
    odd_torsion_card_of_exact_x_roots a b 7 (by decide) roots
      (by
        intro point nonzeroPoint killed
        apply rootFinite.mem_toFinset.mpr
        apply (Polynomial.mem_rootSet_of_ne nonzero).mpr
        have vanishes := seven_torsion_polynomial_vanishes
          a b twoNonzero point nonzeroPoint killed
        simpa [psi, Polynomial.aeval_def,
          Cryptopals.QuadraticTwistCount.shortCurve,
          Cryptopals.SchoofTorsionRing.shortCurve] using vanishes)
      (by
        intro x member
        have root : psi.eval x = 0 := by
          have h := Polynomial.aeval_eq_zero_of_mem_rootSet
            (rootFinite.mem_toFinset.mp member)
          simpa [Polynomial.aeval_def] using h
        exact seven_root_lifts_to_torsion a b x twoNonzero root)
  rw [Set.ncard_eq_toFinset_card _ finite]
  rw [doubled, rootsCard']

theorem seven_torsion_subgroup_card_fortynine_of_squarefree
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (sevenNonzero : (7 : K) ≠ 0)
    (squarefree : Squarefree
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (7 : ℤ))) :
    Nat.card (AddSubgroup.torsionBy (shortCurve a b).Point 7) = 49 := by
  let nonzero : Set (shortCurve a b).Point :=
    {point | point ≠ 0 ∧ 7 • point = 0}
  have count : nonzero.ncard = 48 :=
    seven_nonzero_torsion_card_fortyeight_of_squarefree
      a b twoNonzero sevenNonzero squarefree
  have finite : nonzero.Finite :=
    Set.finite_of_ncard_ne_zero (by rw [count]; decide)
  have prime : Fact (Nat.Prime 7) := ⟨by decide⟩
  exact Cryptopals.SchoofFrobeniusMatrix.torsion_card_of_nonzero_count
    7 finite count

theorem seven_torsion_rank_two_of_squarefree
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (twoNonzero : (2 : K) ≠ 0)
    (sevenNonzero : (7 : K) ≠ 0)
    (squarefree : Squarefree
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (7 : ℤ))) :
    Nonempty ((AddSubgroup.torsionBy (shortCurve a b).Point 7) ≃ₗ[ZMod 7]
      (Fin 2 → ZMod 7)) := by
  let nonzero : Set (shortCurve a b).Point :=
    {point | point ≠ 0 ∧ 7 • point = 0}
  have count : nonzero.ncard = 48 :=
    seven_nonzero_torsion_card_fortyeight_of_squarefree
      a b twoNonzero sevenNonzero squarefree
  have finite : nonzero.Finite :=
    Set.finite_of_ncard_ne_zero (by rw [count]; decide)
  have prime : Fact (Nat.Prime 7) := ⟨by decide⟩
  exact Cryptopals.SchoofFrobeniusMatrix.torsion_coordinates_of_nonzero_count
    7 finite count

end Cryptopals.SchoofPsi7Count
