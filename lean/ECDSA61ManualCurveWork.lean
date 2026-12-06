import ECDSA61ManualCurveRoute
import AffineScalarWork

set_option autoImplicit false
set_option Elab.async false

/-! Elementary bit-position account for the exact point-operation shape
of `ECDSA61ManualCurveRoute.run` followed by `verify`: seven manual binary
scalar loops and two manual affine additions. This prices the mathematical
arithmetic path, not host-language dispatch or validation guards. -/
namespace Cryptopals.ECDSA61ManualCurveWork

open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineArithmeticWork

variable (p : Nat) [Fact (Nat.Prime p)]

def routeCost (a : Int) (b : ZMod p) (base : (curve (a : ZMod p) b).Point)
    (secret u1 u2 inverseCoefficient chosen : Nat) : Nat :=
  let publicPoint := secret • base
  let first := u1 • base
  let second := u2 • publicPoint
  let signing := first + second
  let forgedBase := inverseCoefficient • signing
  let forgedPublic := chosen • forgedBase
  AffineScalarWork.natural p a b secret 0 base +
    AffineScalarWork.natural p a b u1 0 base +
    AffineScalarWork.natural p a b u2 0 publicPoint +
    AffinePointWork.addition p a b first second +
    AffineScalarWork.natural p a b inverseCoefficient 0 signing +
    AffineScalarWork.natural p a b chosen 0 forgedBase +
    AffineScalarWork.natural p a b u1 0 forgedBase +
    AffineScalarWork.natural p a b u2 0 forgedPublic +
    AffinePointWork.addition p a b (u1 • forgedBase) (u2 • forgedPublic)

def scalarCap (bits scalarBits : Nat) : Nat :=
  scalarBits * (2 * additionBudget bits + 3 * (scalarBits + 1) + 8) + 1

def routeBudget (bits scalarBits : Nat) : Nat :=
  7 * scalarCap bits scalarBits + 2 * additionBudget bits

theorem route_cost_le (a : Int) (b : ZMod p)
    (base : (curve (a : ZMod p) b).Point)
    (secret u1 u2 inverseCoefficient chosen bits scalarBits : Nat)
    (within : p < 2 ^ bits) (ha : |a| ≤ p)
    (secretSize : secret.size ≤ scalarBits)
    (u1Size : u1.size ≤ scalarBits) (u2Size : u2.size ≤ scalarBits)
    (inverseSize : inverseCoefficient.size ≤ scalarBits)
    (chosenSize : chosen.size ≤ scalarBits) :
    routeCost p a b base secret u1 u2 inverseCoefficient chosen ≤
      routeBudget bits scalarBits := by
  have scalarPrice (scalar : Nat) (point : (curve (a : ZMod p) b).Point)
      (size : scalar.size ≤ scalarBits) :
      AffineScalarWork.natural p a b scalar 0 point ≤
        scalarCap bits scalarBits := by
    have actual := AffineScalarWork.natural_bound p a b bits scalarBits scalar
      within ha size 0 point
    have sizeBound := Nat.mul_le_mul_right
      (2 * additionBudget bits + 3 * (scalarBits + 1) + 8) size
    unfold scalarCap
    omega
  have first := scalarPrice secret base secretSize
  have second := scalarPrice u1 base u1Size
  have third := scalarPrice u2 (secret • base) u2Size
  have fourth := AffinePointWork.addition_bound p a b bits within ha
    (u1 • base) (u2 • secret • base)
  have fifth := scalarPrice inverseCoefficient
    (u1 • base + u2 • secret • base) inverseSize
  have sixth := scalarPrice chosen
    (inverseCoefficient • (u1 • base + u2 • secret • base)) chosenSize
  have seventh := scalarPrice u1
    (inverseCoefficient • (u1 • base + u2 • secret • base)) u1Size
  have eighth := scalarPrice u2
    (chosen • inverseCoefficient • (u1 • base + u2 • secret • base)) u2Size
  have ninth := AffinePointWork.addition_bound p a b bits within ha
    (u1 • inverseCoefficient • (u1 • base + u2 • secret • base))
    (u2 • chosen • inverseCoefficient • (u1 • base + u2 • secret • base))
  unfold routeCost routeBudget
  dsimp only
  omega

end Cryptopals.ECDSA61ManualCurveWork
