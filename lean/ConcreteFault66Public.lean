import Fault66BoundedScan
import ConcreteChallenge60Base

/-! The final bit of the official deterministic Challenge 66 fixture is
resolved against the actual public point on the published curve. -/
namespace Cryptopals.ConcreteFault66Public

open Cryptopals.ConcreteCurve Cryptopals.FaultOracle

private abbrev Point := (curve 11279326).Point

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
def officialPublic : Point := by
  letI : (curve 11279326).IsElliptic := base_elliptic
  exact .some 41964912526249355003496828854494793876
    93064218220857040438135262518176071668
    ((curve 11279326).equation_iff_nonsingular.mp
      (((curve 11279326).equation_iff
        41964912526249355003496828854494793876
        93064218220857040438135262518176071668).mpr
        (by decide +kernel)))

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem official_public_point :
    0xD3A5B79D • challenge60BasePoint = officialPublic := by
  decide +kernel

theorem official_base_nonzero : challenge60BasePoint ≠ 0 := by
  decide

/-- The thirty fault-inferred bits plus the published public point uniquely
select the final `1` bit of the fixture scalar. -/
theorem official_final_bit :
    finalBitFromPublic challenge60BasePoint
      (coefficient 1 (officialTargets.map fun bit => !bit))
      officialPublic = some true := by
  let known := coefficient 1 (officialTargets.map fun bit => !bit)
  have h := finalBitFromPublic_correct challenge60BasePoint known
    true official_base_nonzero
  have scalar : 2 * known + (if true then 1 else 0) = 0xD3A5B79D := by
    simpa [known] using official_recovered_scalar
  rw [scalar, official_public_point] at h
  exact h

end Cryptopals.ConcreteFault66Public
