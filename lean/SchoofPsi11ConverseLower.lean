import SchoofPsi11PublishedRootLaw

/-! Denominator exclusions for the converse eleventh-division law follow
    from coprimality of 11 with the lower scalar multiples. -/
namespace Cryptopals.SchoofPsi11ConverseLower

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup

theorem eleven_torsion_small_multiples_nonzero
    {G : Type*} [AddCommGroup G] (P : G) (pNonzero : P ≠ 0)
    (torsion : 11 • P = 0) :
    2 • P ≠ 0 ∧ 3 • P ≠ 0 ∧ 4 • P ≠ 0 ∧
      5 • P ≠ 0 ∧ 6 • P ≠ 0 := by
  have twelve : 12 • P = P := by
    rw [show (12 : ℕ) = 11 + 1 by decide, add_nsmul, torsion]
    simp
  have small (n k : ℕ) (hk : n * k = 12) : n • P ≠ 0 := by
    intro hn
    have twelveZero : 12 • P = 0 := by
      rw [← hk, mul_nsmul, hn]
      simp
    exact pNonzero (twelve.symm.trans twelveZero)
  have five : 5 • P ≠ 0 := by
    intro hz
    have eleven : 11 • P = P := by
      rw [show (11 : ℕ) = 5 * 2 + 1 by decide,
        add_nsmul, mul_nsmul, hz]
      simp
    exact pNonzero (torsion.symm.trans eleven).symm
  exact ⟨small 2 6 (by decide), small 3 4 (by decide),
    small 4 3 (by decide), five, small 6 2 (by decide)⟩

theorem eleven_torsion_nonvertical
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (torsion :
      11 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    y ≠ 0 := by
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have doubleNonzero :=
    (eleven_torsion_small_multiples_nonzero P
      (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) torsion).1
  intro zeroY
  subst y
  have doubleZero : 2 • P = 0 := by
    apply groupAffine_injective a b
    simp only [two_nsmul]
    rw [group_double_vertical a b x onCurve]
    rfl
  exact doubleNonzero doubleZero

theorem eleven_torsion_psi3_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (torsion :
      11 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ≠ 0 := by
  intro zero
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have hostRoot : (Cryptopals.SchoofTorsionRing.hostPsi3 a b).eval x = 0 := by
    simpa [Cryptopals.SchoofTorsionRing.hostPsi3_eq_classical,
      Cryptopals.SchoofTorsionRing.shortCurve,
      QuadraticTwistCount.shortCurve] using zero
  have tripleZero : 3 • P = 0 :=
    three_torsion_of_hostPsi3_root a b x y onCurve twoNonzero
      (eleven_torsion_nonvertical a b x y onCurve torsion) hostRoot
  exact (eleven_torsion_small_multiples_nonzero P
    (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) torsion).2.1
      tripleZero

theorem eleven_torsion_psi4_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (torsion :
      11 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((SchoofTorsionRing.shortCurve a b).preΨ₄).eval x ≠ 0 := by
  intro zero
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have fourthZero : 4 • P = 0 :=
    Cryptopals.SchoofPsi7GroupLaw.psi4_zero_implies_four_torsion
      a b x y onCurve twoNonzero
      (eleven_torsion_nonvertical a b x y onCurve torsion) zero
  exact (eleven_torsion_small_multiples_nonzero P
    (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) torsion).2.2.1
      fourthZero

theorem eleven_torsion_psi5_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (torsion :
      11 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((SchoofTorsionRing.shortCurve a b).preΨ (5 : ℤ)).eval x ≠ 0 := by
  intro zero
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have fifthZero : 5 • P = 0 :=
    Cryptopals.SchoofPsi5GroupLaw.psi5_root_implies_five_torsion
      a b x y onCurve twoNonzero
      (eleven_torsion_nonvertical a b x y onCurve torsion)
      (eleven_torsion_psi3_nonzero a b x y onCurve twoNonzero torsion)
      zero
  exact (eleven_torsion_small_multiples_nonzero P
    (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) torsion).2.2.2.1
      fifthZero

end Cryptopals.SchoofPsi11ConverseLower
