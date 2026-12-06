import CanonicalScalarArithmetic

set_option autoImplicit false
set_option Elab.async false

/-! The ECDSA key-duplication curve route uses five manual binary scalar
loops and one manual affine addition. All values are canonical integer
coordinates; no field-library point operation occurs in the program. -/
namespace Cryptopals.ECDSA61ManualCurveRoute

open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineCanonicalCoordinates
open Cryptopals.CanonicalScalarArithmetic

variable (p : Nat) [Fact (Nat.Prime p)]

private theorem bind_ok {α β : Type} (value : α)
    (next : α → Except Unit β) :
    (Except.ok value >>= next) = next value := rfl

def run (a b : ZMod p) (base : (curve a b).Point)
    (secret u1 u2 inverseCoefficient chosen : Nat) :
    Except Unit (Raw Nat × Raw Nat × Raw Nat) := do
  let publicPoint ← natural p a (pointCoordinates p base) secret
  let first ← natural p a (pointCoordinates p base) u1
  let second ← natural p a publicPoint u2
  let signing ← addCoordinates p a first second
  let forgedBase ← natural p a signing inverseCoefficient
  let forgedPublic ← natural p a forgedBase chosen
  return (publicPoint, forgedBase, forgedPublic)

theorem run_exact (a b : ZMod p) (base : (curve a b).Point)
    (secret u1 u2 inverseCoefficient chosen : Nat) :
    let publicPoint := secret • base
    let signing := u1 • base + u2 • publicPoint
    let forgedBase := inverseCoefficient • signing
    let forgedPublic := chosen • forgedBase
    run p a b base secret u1 u2 inverseCoefficient chosen =
      .ok (pointCoordinates p publicPoint,
        pointCoordinates p forgedBase, pointCoordinates p forgedPublic) := by
  unfold run
  rw [natural_exact p a b base secret]
  simp only [bind_ok]
  rw [natural_exact p a b base u1]
  simp only [bind_ok]
  rw [natural_exact p a b (secret • base) u2]
  simp only [bind_ok]
  rw [add_coordinates_group p a b (u1 • base) (u2 • secret • base)]
  simp only [bind_ok]
  rw [natural_exact p a b (u1 • base + u2 • secret • base) inverseCoefficient]
  simp only [bind_ok]
  rw [natural_exact p a b
    (inverseCoefficient • (u1 • base + u2 • secret • base)) chosen]
  rfl

def verify (a : ZMod p) (base publicPoint : Raw Nat)
    (u1 u2 : Nat) : Except Unit (Raw Nat) := do
  let first ← natural p a base u1
  let second ← natural p a publicPoint u2
  addCoordinates p a first second

theorem verify_exact (a b : ZMod p)
    (base publicPoint : (curve a b).Point) (u1 u2 : Nat) :
    verify p a (pointCoordinates p base) (pointCoordinates p publicPoint) u1 u2 =
      .ok (pointCoordinates p (u1 • base + u2 • publicPoint)) := by
  unfold verify
  rw [natural_exact p a b base u1]
  simp only [bind_ok]
  rw [natural_exact p a b publicPoint u2]
  simp only [bind_ok]
  exact add_coordinates_group p a b (u1 • base) (u2 • publicPoint)

end Cryptopals.ECDSA61ManualCurveRoute
