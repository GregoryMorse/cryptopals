import SchoofPsi19LowerRoot
import SchoofPsi19Count

/-! Every geometric Ψ₁₉ root lifts to a curve point with both consecutive
classical fractions defined and equal. -/
namespace Cryptopals.SchoofPsi19GeometricRoot

open Cryptopals.QuadraticTwistCount
open Polynomial

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem root_lifts_with_valid_nine_ten_fractions
    {K : Type*} [Field K] [IsAlgClosed K] [DecidableEq K]
    [Algebra (ZMod field) K]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (x : K) (root : x ∈ (W.preΨ (19 : ℤ)).rootSet K) :
    ∃ y : K,
      (shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Nonsingular x y ∧
      ((shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).ΨSq (9 : ℤ)).eval x ≠ 0 ∧
      ((shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).ΨSq (10 : ℤ)).eval x ≠ 0 ∧
      ((shortCurve ((-95051 : ℤ) : K)
        ((11279326 : ℤ) : K)).Φ (9 : ℤ)).eval x /
          ((shortCurve ((-95051 : ℤ) : K)
            ((11279326 : ℤ) : K)).ΨSq (9 : ℤ)).eval x =
        ((shortCurve ((-95051 : ℤ) : K)
          ((11279326 : ℤ) : K)).Φ (10 : ℤ)).eval x /
          ((shortCurve ((-95051 : ℤ) : K)
            ((11279326 : ℤ) : K)).ΨSq (10 : ℤ)).eval x := by
  let hom := algebraMap (ZMod field) K
  have baseRoot : (W.preΨ (19 : ℤ)).eval₂ hom x = 0 := by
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
  obtain ⟨nine, ten⟩ :=
    Cryptopals.SchoofPsi19LowerRoot.denominators_nonzero_at_classical_root
      x y onCurve baseRoot
  have sameFractions :=
    Cryptopals.SchoofPsi19LowerRoot.fractions_agree_at_classical_root
      x y onCurve baseRoot
  exact ⟨y, onCurve, nine, ten, sameFractions⟩

end Cryptopals.SchoofPsi19GeometricRoot
