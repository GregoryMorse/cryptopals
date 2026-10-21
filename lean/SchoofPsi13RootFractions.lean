import SchoofPsi13Initial
import SchoofPsi13Exceptional
import SchoofPsi13PublishedSevenDenominator
import PrattField

/-! Both classical consecutive-multiple x-fractions agree at every
    published Ψ₁₃ root on the curve. The sixth fraction is already
    identified with the actual 6P point; the seventh is the next gate. -/
namespace Cryptopals.SchoofPsi13RootFractions

open Cryptopals.QuadraticTwistCount

private abbrev field : ℕ := 233970423115425145524320034830162017933
private instance : Fact (Nat.Prime field) :=
  ⟨by simpa [field] using
    Cryptopals.PrattField.published_field_prime_literal⟩

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem fractions_agree_at_classical_root
    {K : Type*} [Field K] [DecidableEq K]
    [Algebra (ZMod field) K] [CharP K field]
    [(shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).IsElliptic]
    (x y : K)
    (point : (shortCurve ((-95051 : ℤ) : K)
      ((11279326 : ℤ) : K)).Nonsingular x y)
    (root : ((W.preΨ (13 : ℤ)).map
      (algebraMap (ZMod field) K)).eval x = 0) :
    let a : K := ((-95051 : ℤ) : K)
    let b : K := ((11279326 : ℤ) : K)
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ (6 : ℤ)).eval x /
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq (6 : ℤ)).eval x =
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ (7 : ℤ)).eval x /
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq (7 : ℤ)).eval x := by
  let hom := algebraMap (ZMod field) K
  let a : K := ((-95051 : ℤ) : K)
  let b : K := ((11279326 : ℤ) : K)
  have aEq : hom (-95051 : ZMod field) = a := by
    change hom (-95051 : ZMod field) = ((-95051 : ℤ) : K)
    simpa only [Int.cast_neg, Int.cast_ofNat] using
      (map_intCast hom (-95051 : ℤ))
  have bEq : hom (11279326 : ZMod field) = b := by
    change hom (11279326 : ZMod field) = ((11279326 : ℤ) : K)
    simpa only [Int.cast_ofNat] using
      (map_intCast hom (11279326 : ℤ))
  have curveMap : W.map hom =
      Cryptopals.SchoofTorsionRing.shortCurve a b := by
    ext <;> simp [W, Cryptopals.SchoofTorsionRing.shortCurve, aEq, bEq]
  have psiMap : (W.preΨ (13 : ℤ)).map hom =
      (Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (13 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have classicalRoot :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ
        (13 : ℤ)).eval x = 0 := by
    rw [← psiMap]
    exact root
  have twoBase : (2 : ZMod field) ≠ 0 := by decide
  have twoNonzero : (2 : K) ≠ 0 := by
    have mapped := (RingHom.injective hom).ne twoBase
    simpa only [map_ofNat, map_zero] using mapped
  have sixth :=
    Cryptopals.SchoofPsi13Exceptional.psi13_root_six_denominator_nonzero
      a b x y point twoNonzero classicalRoot
  have seventh :=
    Cryptopals.SchoofPsi13PublishedSevenDenominator.seventh_denominator_nonzero_at_classical_root
      x root
  exact (Cryptopals.SchoofPsi13Initial.classical_psi13_root_iff_six_seven_x
    a b x sixth seventh).mp classicalRoot

end Cryptopals.SchoofPsi13RootFractions
