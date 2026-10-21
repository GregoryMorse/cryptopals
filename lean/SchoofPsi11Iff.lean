import SchoofPsi11Converse

/-! Exact pointwise eleventh division-polynomial characterization. -/
namespace Cryptopals.SchoofPsi11Iff

theorem psi11_root_iff_eleven_torsion
    {K : Type*} [Field K] [DecidableEq K]
    (a b x y : K)
    [(Cryptopals.QuadraticTwistCount.shortCurve a b).IsElliptic]
    (onCurve : (Cryptopals.QuadraticTwistCount.shortCurve a b).Nonsingular x y)
    (twoNonzero : (2 : K) ≠ 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (11 : ℤ)).eval x = 0 ↔
      11 • WeierstrassCurve.Affine.Point.some x y onCurve = 0 := by
  constructor
  · exact Cryptopals.SchoofPsi11RootLaw.psi11_root_implies_eleven_torsion
      a b x y onCurve twoNonzero
  · exact Cryptopals.SchoofPsi11Converse.eleven_torsion_implies_psi11_root
      a b x y onCurve twoNonzero

end Cryptopals.SchoofPsi11Iff
