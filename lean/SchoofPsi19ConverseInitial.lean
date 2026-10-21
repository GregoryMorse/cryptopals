import SchoofPsi19Initial
import SchoofPrimeTorsion

/-! The converse geometric step, with the actual scalar-coordinate
formula obligations stated explicitly. -/
namespace Cryptopals.SchoofPsi19ConverseInitial

open Cryptopals.QuadraticTwistCount
open Cryptopals.SchoofTorsionFibers
open Polynomial

theorem nineteen_torsion_ninth_tenth_nonzero
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (nonzero : point ≠ 0) (killed : 19 • point = 0) :
    9 • point ≠ 0 ∧ 10 • point ≠ 0 := by
  constructor
  · exact Cryptopals.SchoofPrimeTorsion.nineteen_torsion_small_multiples_nonzero
      point nonzero killed 9 (by decide) (by decide)
  · exact Cryptopals.SchoofPrimeTorsion.nineteen_torsion_small_multiples_nonzero
      point nonzero killed 10 (by decide) (by decide)

theorem nineteen_torsion_ninth_tenth_same_x
    {K : Type*} [Field K] [DecidableEq K]
    (a b : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (killed : 19 • point = 0) :
    xCoord a b (9 • point) = xCoord a b (10 • point) :=
  Cryptopals.SchoofPrimeTorsion.odd_torsion_consecutive_same_x
    a b 9 point (by simpa using killed)

theorem nineteen_torsion_implies_root_of_coordinate_formulas
    {K : Type*} [Field K] [DecidableEq K]
    (a b x : K) [(shortCurve a b).IsElliptic]
    (point : (shortCurve a b).Point)
    (ninthDenominator :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq (9 : ℤ)).eval x ≠ 0)
    (tenthDenominator :
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq (10 : ℤ)).eval x ≠ 0)
    (ninthX : xCoord a b (9 • point) =
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ (9 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq (9 : ℤ)).eval x)
    (tenthX : xCoord a b (10 • point) =
      ((Cryptopals.SchoofTorsionRing.shortCurve a b).Φ (10 : ℤ)).eval x /
        ((Cryptopals.SchoofTorsionRing.shortCurve a b).ΨSq (10 : ℤ)).eval x)
    (killed : 19 • point = 0) :
    ((Cryptopals.SchoofTorsionRing.shortCurve a b).preΨ (19 : ℤ)).eval x = 0 := by
  apply (Cryptopals.SchoofPsi19Initial.classical_psi19_root_iff_nine_ten_x
    a b x ninthDenominator tenthDenominator).2
  rw [← ninthX, ← tenthX]
  exact nineteen_torsion_ninth_tenth_same_x a b point killed

end Cryptopals.SchoofPsi19ConverseInitial
