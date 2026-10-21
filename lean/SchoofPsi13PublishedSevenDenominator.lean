import SchoofPsi13ScanPsi7Unit
import SchoofPsi13ScanUnitMeaning
import SchoofPsi13RootBridge
import SchoofPsi7Published

/-! A checked quotient inverse excludes the seventh division denominator
    at every root of the published curve's classical Ψ₁₃. -/
namespace Cryptopals.SchoofPsi13PublishedSevenDenominator

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem psi7_source_matches :
    Cryptopals.SchoofPsi13ScanPsi7Unit.value =
      Cryptopals.SchoofPsi7PublishedData.coefficients := by
  decide

theorem psi7_nonzero_at_classical_root
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (13 : ℤ)).map hom).eval x = 0) :
    ((W.preΨ (7 : ℤ)).map hom).eval x ≠ 0 := by
  have fastRoot := Cryptopals.SchoofPsi13RootBridge.fast_root_of_classical
    hom x root
  have unit :=
    Cryptopals.SchoofPsi13ScanUnitMeaning.nonzero_of_checked_inverse
      hom x Cryptopals.SchoofPsi13ScanPsi7Unit.value
      Cryptopals.SchoofPsi13ScanPsi7Unit.inverse fastRoot
      Cryptopals.SchoofPsi13ScanPsi7Unit.checked
  have source :
      Cryptopals.SchoofTorsionRing.fromCoefficients
        (Cryptopals.SchoofIntBridge.castCoefficients field
          Cryptopals.SchoofPsi13ScanPsi7Unit.value) =
        W.preΨ (7 : ℤ) := by
    rw [psi7_source_matches]
    simpa only [Cryptopals.SchoofPsi7PublishedBase.denote] using
      Cryptopals.SchoofPsi7Published.published_psi7_represents_classical
  change (Cryptopals.SchoofTorsionRing.fromCoefficients
    (Cryptopals.SchoofIntBridge.castCoefficients field
      Cryptopals.SchoofPsi13ScanPsi7Unit.value)).eval₂ hom x ≠ 0 at unit
  rw [source, Polynomial.eval₂_eq_eval_map] at unit
  exact unit

theorem seventh_denominator_nonzero_at_classical_root
    {K : Type*} [Field K] [Algebra (ZMod field) K]
    (x : K)
    (root : ((W.preΨ (13 : ℤ)).map
      (algebraMap (ZMod field) K)).eval x = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve
      ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).ΨSq (7 : ℤ)).eval x ≠ 0 := by
  let hom := algebraMap (ZMod field) K
  have aEq : hom (-95051 : ZMod field) = ((-95051 : ℤ) : K) := by
    simpa only [Int.cast_neg, Int.cast_ofNat] using
      (map_intCast hom (-95051 : ℤ))
  have bEq : hom (11279326 : ZMod field) = ((11279326 : ℤ) : K) := by
    simpa only [Int.cast_ofNat] using
      (map_intCast hom (11279326 : ℤ))
  have curveMap : W.map hom =
      Cryptopals.SchoofTorsionRing.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K) := by
    ext <;> simp [W, Cryptopals.SchoofTorsionRing.shortCurve, aEq, bEq]
  have psiMap : (W.preΨ (7 : ℤ)).map hom =
      (Cryptopals.SchoofTorsionRing.shortCurve
        ((-95051 : ℤ) : K) ((11279326 : ℤ) : K)).preΨ (7 : ℤ) := by
    rw [← WeierstrassCurve.map_preΨ, curveMap]
  have nonzero := psi7_nonzero_at_classical_root hom x root
  rw [psiMap] at nonzero
  simpa only [WeierstrassCurve.ΨSq,
      show ¬ Even (7 : ℤ) by decide,
      ↓reduceIte, Polynomial.eval_mul, Polynomial.eval_pow,
      Polynomial.eval_one, _root_.mul_one] using
    pow_ne_zero 2 nonzero

end Cryptopals.SchoofPsi13PublishedSevenDenominator
