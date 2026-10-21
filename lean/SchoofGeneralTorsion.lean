import SchoofTorsionRing
import QuadraticTwistCount
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.MulByInt.DivisionPolynomialSeparable
import TauCeti.AlgebraicGeometry.EllipticCurve.Isogeny.MulByInt.KernelCard

namespace Cryptopals.SchoofGeneralTorsion

theorem division_polynomial_squarefree (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    [(SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (n : Nat) (primeToField : (n : ZMod p) ≠ 0) :
    Squarefree ((SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p)).preΨ (n : Int)) := by
  exact (WeierstrassCurve.separable_preΨ (SchoofTorsionRing.shortCurve (a : ZMod p) (b : ZMod p))
    (by exact_mod_cast primeToField : ((n : Int) : ZMod p) ≠ 0)).squarefree

theorem torsion_cardinality {K : Type} [Field K] [DecidableEq K] [IsAlgClosed K]
    (a b : K) [(QuadraticTwistCount.shortCurve a b).IsElliptic]
    (n : Nat) (primeToField : (n : K) ≠ 0) :
    Nat.card (AddSubgroup.torsionBy (QuadraticTwistCount.shortCurve a b).Point n) = n ^ 2 := by
  let curve := QuadraticTwistCount.shortCurve a b
  have nonzero : ((n : Int) : K) ≠ 0 := by exact_mod_cast primeToField
  have count := TauCeti.Isogeny.card_ker_mulByIntIsogeny_of_isAlgClosed curve
    (hn := TauCeti.Isogeny.psiFunctionField_ne_zero curve nonzero) nonzero
  rw [TauCeti.Isogeny.ker_mulByIntIsogeny_eq_torsionBy] at count
  rw [WeierstrassCurve.Affine.baseChange_self] at count
  have scalar : AddSubgroup.torsionBy curve.Point (n : Int) = AddSubgroup.torsionBy curve.Point n := by
    ext point
    change (n : Int) • point = 0 ↔ n • point = 0
    simp only [natCast_zsmul]
  simpa only [scalar, Int.natAbs_natCast] using count

end Cryptopals.SchoofGeneralTorsion
