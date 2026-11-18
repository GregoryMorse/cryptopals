import QuadraticTwistCount
import BoundedTrialPrimePowers

set_option autoImplicit false

/-! The paired cardinality identity supplies two positive integers to the
bounded factorizer, with the first count coming from an optional report. -/
namespace Cryptopals.CurveOrderFactorization

open QuadraticTwistCount

structure Report where
  mainOrder : Nat
  pairedOrder : Nat
  mainFactors : BoundedTrialPrimePowers.Result
  pairedFactors : BoundedTrialPrimePowers.Result

def report (limit main paired : Nat) : Report :=
  ⟨main, paired, BoundedTrialPrimePowers.factor limit main, BoundedTrialPrimePowers.factor limit paired⟩

def attach (limit fieldSize : Nat) (count : Option Int) : Option Report :=
  count.bind fun signed =>
    let main := signed.toNat
    let total := 2 * fieldSize + 2
    if 0 < main ∧ main < total then some (report limit main (total - main)) else none

theorem attach_none (limit fieldSize : Nat) : attach limit fieldSize none = none := rfl

theorem attach_rejects_iff (limit fieldSize : Nat) (count : Int) :
    attach limit fieldSize (some count) = none ↔ count ≤ 0 ∨ 2 * fieldSize + 2 ≤ count.toNat := by
  by_cases valid : 0 < count.toNat ∧ count.toNat < 2 * fieldSize + 2
  · rw [attach, Option.bind_some, ite_eq_left valid]
    constructor
    · intro impossible
      cases impossible
    · rintro (nonpositive | tooLarge)
      · exact (Nat.ne_of_gt valid.1 (Int.toNat_eq_zero.mpr nonpositive)).elim
      · exact (Nat.not_le_of_gt valid.2 tooLarge).elim
  · rw [attach, Option.bind_some, ite_eq_right valid]
    constructor
    · intro _
      by_cases positive : 0 < count.toNat
      · exact Or.inr (Nat.le_of_not_gt (fun bounded => valid ⟨positive, bounded⟩))
      · exact Or.inl (Int.toNat_eq_zero.mp (by omega))
    · intro _
      rfl

theorem attach_exact (limit fieldSize main paired : Nat) (mainPositive : 0 < main)
    (pairedPositive : 0 < paired) (sum : main + paired = 2 * fieldSize + 2) :
    attach limit fieldSize (some (main : Int)) = some (report limit main paired) := by
  have within : main < 2 * fieldSize + 2 := by omega
  have other : 2 * fieldSize + 2 - main = paired := by omega
  simp only [attach, Option.bind_some, Int.toNat_natCast, mainPositive, within, and_self, ite_true, other]

theorem scaled_discriminant {K : Type*} [Field K] (d a b : K) :
    (shortCurve (a * d ^ 2) (b * d ^ 3)).Δ = d ^ 6 * (shortCurve a b).Δ := by
  simp [shortCurve, WeierstrassCurve.Δ, WeierstrassCurve.b₂, WeierstrassCurve.b₄,
    WeierstrassCurve.b₆, WeierstrassCurve.b₈]
  ring

theorem paired_curve_elliptic {K : Type*} [Field K] (d a b : K)
    [(shortCurve a b).IsElliptic] (nonzero : d ≠ 0) :
    (shortCurve (a * d ^ 2) (b * d ^ 3)).IsElliptic := by
  refine ⟨?_⟩
  rw [scaled_discriminant]
  exact (isUnit_iff_ne_zero.mpr (pow_ne_zero _ nonzero)).mul (shortCurve a b).isUnit_Δ

private theorem order_positive {K : Type*} [Field K] [Fintype K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic] : 0 < Nat.card (shortCurve a b).Point := by
  rw [shortCurve_card]
  omega

theorem report_work (limit main paired : Nat) (mainPositive : 0 < main) (pairedPositive : 0 < paired) :
    (report limit main paired).mainFactors.tested + (report limit main paired).pairedFactors.tested ≤
      2 * (limit - 1) := by
  have mainWork := (BoundedTrialPrimePowers.factor_correct limit main mainPositive).work
  have pairedWork := (BoundedTrialPrimePowers.factor_correct limit paired pairedPositive).work
  change (BoundedTrialPrimePowers.factor limit main).tested +
    (BoundedTrialPrimePowers.factor limit paired).tested ≤ 2 * (limit - 1)
  omega

theorem attach_curve_count {K : Type*} [Field K] [Fintype K] [DecidableEq K] (d a b : K)
    [(shortCurve a b).IsElliptic] (odd : ringChar K ≠ 2) (nonsquare : quadraticChar K d = -1)
    (nonzero : d ≠ 0) (limit : Nat) (count : Option Int)
    (countExact : count = some (Nat.card (shortCurve a b).Point : Int)) :
    let main := Nat.card (shortCurve a b).Point
    let paired := Nat.card (shortCurve (a * d ^ 2) (b * d ^ 3)).Point
    let output := report limit main paired
    attach limit (Fintype.card K) count = some output ∧
      BoundedTrialPrimePowers.Correct limit 2 main output.mainFactors ∧
      BoundedTrialPrimePowers.Correct limit 2 paired output.pairedFactors ∧
      output.mainFactors.tested + output.pairedFactors.tested ≤ 2 * (limit - 1) := by
  let := paired_curve_elliptic d a b nonzero
  have mainPositive := order_positive a b
  have pairedPositive := order_positive (a * d ^ 2) (b * d ^ 3)
  have sum := paired_short_curve_card d a b odd nonsquare nonzero
  refine ⟨?_,
    BoundedTrialPrimePowers.factor_correct limit _ mainPositive,
    BoundedTrialPrimePowers.factor_correct limit _ pairedPositive,
    report_work limit _ _ mainPositive pairedPositive⟩
  rw [countExact]
  exact attach_exact limit _ _ _ mainPositive pairedPositive sum

end Cryptopals.CurveOrderFactorization
