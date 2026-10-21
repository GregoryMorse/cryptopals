import SchoofPsi7Exceptional
import SchoofPsi5GroupLaw

/-! First converse-direction exclusions: a nonidentity 13-torsion point
    has no vanishing lower nonzero scalar multiple and is not vertical. -/
namespace Cryptopals.SchoofPsi13ConverseLower

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofProjectiveGroup

theorem thirteen_torsion_small_multiples_nonzero
    {G : Type*} [AddCommGroup G] (P : G)
    (nonzero : P ≠ 0) (killed : 13 • P = 0)
    (n : ℕ) (positive : 0 < n) (small : n < 13) : n • P ≠ 0 := by
  have orderDvd : addOrderOf P ∣ 13 :=
    (addOrderOf_dvd_iff_nsmul_eq_zero).2 killed
  have prime : Nat.Prime 13 := by decide
  have orderEq : addOrderOf P = 13 := by
    rcases (Nat.dvd_prime prime).1 orderDvd with one | thirteen
    · have pZero : P = 0 := by
        have h : 1 • P = 0 :=
          (addOrderOf_dvd_iff_nsmul_eq_zero).1 (by rw [one])
        simpa using h
      exact False.elim (nonzero pZero)
    · exact thirteen
  intro zero
  have divides : 13 ∣ n := by
    rw [← orderEq]
    exact (addOrderOf_dvd_iff_nsmul_eq_zero).2 zero
  omega

theorem thirteen_torsion_nonvertical
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (killed : 13 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    y ≠ 0 := by
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have doubleNonzero := thirteen_torsion_small_multiples_nonzero
    P (WeierstrassCurve.Affine.Point.some_ne_zero onCurve)
    killed 2 (by decide) (by decide)
  intro zeroY
  subst y
  have doubleZero : 2 • P = 0 := by
    apply groupAffine_injective a b
    simp only [two_nsmul]
    rw [group_double_vertical a b x onCurve]
    rfl
  exact doubleNonzero doubleZero

theorem thirteen_torsion_psi3_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 13 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).Ψ₃).eval x ≠ 0 := by
  intro zero
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have hostRoot : (Cryptopals.SchoofTorsionRing.hostPsi3 a b).eval x = 0 := by
    simpa [Cryptopals.SchoofTorsionRing.hostPsi3_eq_classical,
      Cryptopals.SchoofTorsionRing.shortCurve,
      QuadraticTwistCount.shortCurve] using zero
  have tripleZero : 3 • P = 0 :=
    three_torsion_of_hostPsi3_root a b x y onCurve twoNonzero
      (thirteen_torsion_nonvertical a b x y onCurve killed) hostRoot
  exact (thirteen_torsion_small_multiples_nonzero P
    (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) killed
    3 (by decide) (by decide)) tripleZero

theorem thirteen_torsion_psi4_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 13 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ₄).eval x ≠ 0 := by
  intro zero
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have fourthZero : 4 • P = 0 :=
    Cryptopals.SchoofPsi7GroupLaw.psi4_zero_implies_four_torsion
      a b x y onCurve twoNonzero
      (thirteen_torsion_nonvertical a b x y onCurve killed) zero
  exact (thirteen_torsion_small_multiples_nonzero P
    (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) killed
    4 (by decide) (by decide)) fourthZero

theorem thirteen_torsion_psi5_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 13 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (5 : ℤ)).eval x ≠ 0 := by
  intro zero
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have fifthZero : 5 • P = 0 :=
    Cryptopals.SchoofPsi5GroupLaw.psi5_root_implies_five_torsion
      a b x y onCurve twoNonzero
      (thirteen_torsion_nonvertical a b x y onCurve killed)
      (thirteen_torsion_psi3_nonzero a b x y onCurve twoNonzero killed)
      zero
  exact (thirteen_torsion_small_multiples_nonzero P
    (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) killed
    5 (by decide) (by decide)) fifthZero

theorem thirteen_torsion_psi7_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K) [(shortCurve a b).IsElliptic]
    (onCurve : (shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0)
    (killed : 13 • WeierstrassCurve.Affine.Point.some x y onCurve = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (7 : ℤ)).eval x ≠ 0 := by
  intro zero
  let P : (shortCurve a b).Point :=
    WeierstrassCurve.Affine.Point.some x y onCurve
  have seventhZero : 7 • P = 0 :=
    (Cryptopals.SchoofPsi7Exceptional.psi7_root_iff_seven_torsion
      a b x y onCurve twoNonzero).mp zero
  exact (thirteen_torsion_small_multiples_nonzero P
    (WeierstrassCurve.Affine.Point.some_ne_zero onCurve) killed
    7 (by decide) (by decide)) seventhZero

end Cryptopals.SchoofPsi13ConverseLower
