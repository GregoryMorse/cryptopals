import SchoofPsi19FastProof
import SchoofPsi19PowerCompute

/-! Classical Psi-19 roots satisfy the fast monic quotient relation. -/
namespace Cryptopals.SchoofPsi19RootBridge

private abbrev field : ℕ := 233970423115425145524320034830162017933

private abbrev W : WeierstrassCurve (ZMod field) :=
  Cryptopals.SchoofTorsionRing.shortCurve
    (-95051 : ZMod field) (11279326 : ZMod field)

theorem fast_root_of_classical
    {K : Type*} [Field K] (hom : ZMod field →+* K) (x : K)
    (root : ((W.preΨ (19 : ℤ)).map hom).eval x = 0) :
    Cryptopals.SchoofPsi19FastProof.polynomial.eval₂ hom x = 0 := by
  change (Cryptopals.SchoofTorsionRing.fromCoefficients
    (Cryptopals.SchoofIntBridge.castCoefficients field
      Cryptopals.SchoofPsi19FastModulus.modulus)).eval₂ hom x = 0
  rw [Cryptopals.SchoofPsi19FastProof.modulus_matches_published]
  exact Cryptopals.SchoofPsi19PowerCompute.normalized_root_of_classical
    hom x root

end Cryptopals.SchoofPsi19RootBridge
