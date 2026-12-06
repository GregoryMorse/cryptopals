import ECDSA61ManualCurveRoute
import ConcreteDuplicateECDSA61

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 10000

/-! Challenge 61's certified curve instance: the manual canonical-coordinate
construction and verifier return exactly the documented changed generator,
public point, and unchanged signature verification point. -/
namespace Cryptopals.ConcreteECDSA61ManualRoute

open ConcreteCurve
open ConcreteDuplicateECDSA61Arithmetic
open Cryptopals.AffineCanonicalCoordinates
open Cryptopals.AffinePointArithmetic

private abbrev field : Nat := 233970423115425145524320034830162017933
private local instance : Fact (Nat.Prime field) :=
  ⟨Cryptopals.PrattField.published_field_prime_literal⟩

theorem manual_run_exact :
    ECDSA61ManualCurveRoute.run field (-95051) 11279326
      challenge60BasePoint secret u₁ u₂ inverseCoefficient chosen =
      .ok (pointCoordinates field ConcreteDuplicateECDSA61.originalPublic,
        pointCoordinates field ConcreteDuplicateECDSA61.forgedBase,
        pointCoordinates field ConcreteDuplicateECDSA61.forgedPublic) := by
  change ECDSA61ManualCurveRoute.run field (-95051) 11279326
      challenge60BasePoint secret u₁ u₂ inverseCoefficient chosen =
      .ok (pointCoordinates field (secret • challenge60BasePoint),
        pointCoordinates field
          (inverseCoefficient • (u₁ • challenge60BasePoint +
            u₂ • secret • challenge60BasePoint)),
        pointCoordinates field
          (chosen • inverseCoefficient • (u₁ • challenge60BasePoint +
            u₂ • secret • challenge60BasePoint)))
  exact ECDSA61ManualCurveRoute.run_exact field (-95051) 11279326
    challenge60BasePoint secret u₁ u₂ inverseCoefficient chosen

theorem manual_verification_exact :
    ECDSA61ManualCurveRoute.verify field (-95051)
      (pointCoordinates field ConcreteDuplicateECDSA61.forgedBase)
      (pointCoordinates field ConcreteDuplicateECDSA61.forgedPublic) u₁ u₂ =
      .ok (pointCoordinates field ConcreteDuplicateECDSA61.noncePoint) := by
  exact (ECDSA61ManualCurveRoute.verify_exact field (-95051) 11279326
    ConcreteDuplicateECDSA61.forgedBase
    ConcreteDuplicateECDSA61.forgedPublic u₁ u₂).trans
      (congrArg (fun point => Except.ok (pointCoordinates field point))
        ConcreteDuplicateECDSA61.duplicated_signature_has_same_x.1)

theorem manual_verification_keeps_signature_x :
    ECDSA61ManualCurveRoute.verify field (-95051)
      (pointCoordinates field ConcreteDuplicateECDSA61.forgedBase)
      (pointCoordinates field ConcreteDuplicateECDSA61.forgedPublic) u₁ u₂ =
      .ok (pointCoordinates field ConcreteDuplicateECDSA61.noncePoint) ∧
    106562880298193415723938295415884019181 % order = r :=
  ⟨manual_verification_exact,
    ConcreteDuplicateECDSA61.duplicated_signature_has_same_x.2⟩

def fullManualRun : Except Unit (Raw Nat) := do
  let (_, newBase, newPublic) ← ECDSA61ManualCurveRoute.run field
    (-95051) 11279326 challenge60BasePoint
    secret u₁ u₂ inverseCoefficient chosen
  ECDSA61ManualCurveRoute.verify field (-95051) newBase newPublic u₁ u₂

private theorem sequence_exact {A B C D : Type}
    (first : Except Unit (A × B × C)) (second : B → C → Except Unit D)
    (a : A) (b : B) (c : C) (d : D)
    (firstResult : first = .ok (a, b, c))
    (secondResult : second b c = .ok d) :
    (do let (_, nextB, nextC) ← first; second nextB nextC) = .ok d := by
  rw [firstResult]
  exact secondResult

theorem full_manual_run_exact :
    fullManualRun =
      .ok (pointCoordinates field ConcreteDuplicateECDSA61.noncePoint) := by
  exact sequence_exact
    (ECDSA61ManualCurveRoute.run field (-95051) 11279326
      challenge60BasePoint secret u₁ u₂ inverseCoefficient chosen)
    (fun newBase newPublic => ECDSA61ManualCurveRoute.verify field
      (-95051) newBase newPublic u₁ u₂)
    (pointCoordinates field ConcreteDuplicateECDSA61.originalPublic)
    (pointCoordinates field ConcreteDuplicateECDSA61.forgedBase)
    (pointCoordinates field ConcreteDuplicateECDSA61.forgedPublic)
    (pointCoordinates field ConcreteDuplicateECDSA61.noncePoint)
    manual_run_exact manual_verification_exact

end Cryptopals.ConcreteECDSA61ManualRoute
