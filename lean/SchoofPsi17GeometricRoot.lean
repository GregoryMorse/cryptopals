import SchoofPsi17LowerRoot
import SchoofPsi17Count

/-! Every geometric Ψ₁₇ root has a curve-point lift at which the two
    consecutive classical division-polynomial fractions are defined and equal. -/
namespace Cryptopals.SchoofPsi17GeometricRoot

open Cryptopals.QuadraticTwistCount
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem root_lifts_with_valid_eight_nine_fractions
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (x : K) (root : x ∈ (W.preΨ (17 : ℤ)).rootSet K) :
    ∃ y : K,
      (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Nonsingular x y ∧
      ((shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).ΨSq (8 : ℤ)).eval x ≠ 0 ∧
      ((shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).ΨSq (9 : ℤ)).eval x ≠ 0 ∧
      ((shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Φ (8 : ℤ)).eval x /
          ((shortCurve ((-95051 : ℤ) : K)
            ((11279326 : ℤ) : K)).ΨSq (8 : ℤ)).eval x =
        ((shortCurve ((-95051 : ℤ) : K)
          ((11279326 : ℤ) : K)).Φ (9 : ℤ)).eval x /
          ((shortCurve ((-95051 : ℤ) : K)
            ((11279326 : ℤ) : K)).ΨSq (9 : ℤ)).eval x := by
  let hom := algebraMap (ZMod field) K
  have baseRoot : (W.preΨ (17 : ℤ)).eval₂ hom x = 0 := by
    simpa [W, hom, Polynomial.aeval_def] using
      (Polynomial.aeval_eq_zero_of_mem_rootSet root)
  obtain ⟨y, square⟩ :=
    IsAlgClosed.exists_pow_nat_eq
      (x ^ 3 + ((-95051 : ℤ) : K) * x + ((11279326 : ℤ) : K))
      (by decide : 0 < 2)
  have onCurve : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Nonsingular x y := by
    apply (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).equation_iff_nonsingular.mp
    rw [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).equation_iff]
    simpa [shortCurve] using square
  obtain ⟨eight, nine⟩ :=
    Cryptopals.SchoofPsi17LowerRoot.denominators_nonzero_at_classical_root
      x y onCurve baseRoot
  have sameFractions :=
    Cryptopals.SchoofPsi17LowerRoot.fractions_agree_at_classical_root
      x y onCurve baseRoot
  exact ⟨y, onCurve, eight, nine, sameFractions⟩

end Cryptopals.SchoofPsi17GeometricRoot
