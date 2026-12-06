import ECDSA61ManualCurveWork

set_option autoImplicit false
set_option Elab.async false

/-! Arithmetic-core price for the complete repeated point-call shape:
one original public point, one nonce point, two original validations,
the changed-key construction, and one changed-key validation. Each
validation checks both point orders before its two verification scalars.
The seven-scalar route cost is reused exactly once. -/
namespace Cryptopals.ECDSA61WholeCurveWork

open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineArithmeticWork
open Cryptopals.ECDSA61ManualCurveWork

variable (p : Nat) [Fact (Nat.Prime p)]

def fullCost (a : Int) (b : ZMod p)
    (base : (curve (a : ZMod p) b).Point)
    (secret u1 u2 inverseCoefficient chosen nonce groupOrder : Nat)
    (inverseCost : Nat) : Nat :=
  let publicPoint := secret • base
  let first := u1 • base
  let second := u2 • publicPoint
  let signing := first + second
  let forgedBase := inverseCoefficient • signing
  let forgedPublic := chosen • forgedBase
  routeCost p a b base secret u1 u2 inverseCoefficient chosen +
    AffineScalarWork.natural p a b nonce 0 base +
    2 * (AffineScalarWork.natural p a b groupOrder 0 base +
      AffineScalarWork.natural p a b groupOrder 0 publicPoint +
      AffineScalarWork.natural p a b u1 0 base +
      AffineScalarWork.natural p a b u2 0 publicPoint +
      AffinePointWork.addition p a b first second) +
    AffineScalarWork.natural p a b groupOrder 0 forgedBase +
    AffineScalarWork.natural p a b groupOrder 0 forgedPublic +
    inverseCost

private theorem scalar_le (a : Int) (b : ZMod p)
    (bits scalarBits scalar : Nat)
    (within : p < 2 ^ bits) (ha : |a| ≤ p)
    (size : scalar.size ≤ scalarBits)
    (point : (curve (a : ZMod p) b).Point) :
    AffineScalarWork.natural p a b scalar 0 point ≤
      scalarCap bits scalarBits := by
  have h := AffineScalarWork.natural_bound p a b bits scalarBits scalar
    within ha size 0 point
  have sizeBound := Nat.mul_le_mul_right
    (2 * additionBudget bits + 3 * (scalarBits + 1) + 8) size
  unfold scalarCap
  omega

theorem full_cost_le (a : Int) (b : ZMod p)
    (base : (curve (a : ZMod p) b).Point)
    (secret u1 u2 inverseCoefficient chosen nonce groupOrder inverseCost
      bits scalarBits : Nat)
    (within : p < 2 ^ bits) (ha : |a| ≤ p)
    (secretSize : secret.size ≤ scalarBits)
    (u1Size : u1.size ≤ scalarBits)
    (u2Size : u2.size ≤ scalarBits)
    (inverseSize : inverseCoefficient.size ≤ scalarBits)
    (chosenSize : chosen.size ≤ scalarBits)
    (nonceSize : nonce.size ≤ scalarBits)
    (orderSize : groupOrder.size ≤ scalarBits) :
    fullCost p a b base secret u1 u2 inverseCoefficient chosen nonce
        groupOrder inverseCost ≤
      18 * scalarCap bits scalarBits + 4 * additionBudget bits +
        inverseCost := by
  have route := route_cost_le p a b base secret u1 u2
    inverseCoefficient chosen bits scalarBits within ha secretSize u1Size
    u2Size inverseSize chosenSize
  have nonceBound := scalar_le p a b bits scalarBits nonce
    within ha nonceSize base
  have baseOrderBound := scalar_le p a b bits scalarBits groupOrder
    within ha orderSize base
  have publicOrderBound := scalar_le p a b bits scalarBits groupOrder
    within ha orderSize (secret • base)
  have firstBound := scalar_le p a b bits scalarBits u1
    within ha u1Size base
  have secondBound := scalar_le p a b bits scalarBits u2
    within ha u2Size (secret • base)
  have addBound := AffinePointWork.addition_bound p a b bits within ha
    (u1 • base) (u2 • secret • base)
  have forgedBaseOrderBound := scalar_le p a b bits scalarBits groupOrder
    within ha orderSize
      (inverseCoefficient • (u1 • base + u2 • secret • base))
  have forgedPublicOrderBound := scalar_le p a b bits scalarBits groupOrder
    within ha orderSize
      (chosen • inverseCoefficient • (u1 • base + u2 • secret • base))
  have routeBound :
      routeCost p a b base secret u1 u2 inverseCoefficient chosen ≤
        7 * scalarCap bits scalarBits + 2 * additionBudget bits := by
    simpa only [routeBudget] using route
  dsimp only [fullCost]
  omega

end Cryptopals.ECDSA61WholeCurveWork
