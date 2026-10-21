import SchoofPsi17FastProof

/-! Classical Psi-17 roots satisfy the fast monic quotient relation. -/
namespace Cryptopals.SchoofPsi17RootBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem fast_root_of_classical
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (17 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi17FastProof.polynomial.eval₂ hom x = 0 := by
  change (Cryptopals.SchoofTorsionRing.fromCoefficients
    (Cryptopals.SchoofIntBridge.castCoefficients field
      Cryptopals.SchoofPsi17FastModulus.modulus)).eval₂ hom x = 0
  rw [Cryptopals.SchoofPsi17FastProof.modulus_matches_published]
  exact Cryptopals.SchoofPsi17PowerCompute.normalized_root_of_classical
    hom x root

end Cryptopals.SchoofPsi17RootBridge
