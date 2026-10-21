import TwistSignedCRT
import ConcreteChallenge60Base

/-! Compose the seven-bit signed CRT candidate with the deterministic,
    complete elliptic logarithm for Challenge 60. The actual tag distribution
    and Python/C# source-code refinement are separate obligations. -/
namespace Cryptopals.ConcreteChallenge60Recovery

open Cryptopals.ConcreteCurve
open Cryptopals.TwistSignedCRT
open Cryptopals.TwistUnsignedOracle

theorem one_of_two_public_lifts_is_secret (secret : Nat)
    (lift : (curve 11279326).Point)
    (sameX : lift.xRep = (secret • challenge60BasePoint).xRep) :
    lift = secret • challenge60BasePoint ∨
      -lift = secret • challenge60BasePoint := by
  rcases WeierstrassCurve.Affine.Point.eq_or_eq_neg_of_xRep_eq_xRep
    sameX with same | opposite
  · exact Or.inl same
  · exact Or.inr (by simp [opposite])

theorem reconstructed_scalar_eq_secret (secret : Nat) :
    candidateOfMask (fun modulus => unsignedResidue modulus secret)
      (correctMask secret) +
        (secret / challenge60AttackModulus) * challenge60AttackModulus =
      secret := by
  rw [correctMask_candidate]
  simpa [challenge60AttackModulus, Nat.mul_comm] using
    Nat.mod_add_div secret challenge60AttackModulus

theorem correct_mask_completes_secret (secret : Nat)
    (secretWithin : secret < challenge60Order) :
    let residue := candidateOfMask
      (fun modulus => unsignedResidue modulus secret) (correctMask secret)
    let upper := (challenge60Order - 1 - residue) / challenge60AttackModulus
    IncrementalBabyTable.hostBoundedAdditiveLog
      (challenge60AttackModulus • challenge60BasePoint)
      (secret • challenge60BasePoint - residue • challenge60BasePoint)
      upper = some (secret / challenge60AttackModulus) := by
  dsimp only
  rw [correctMask_candidate]
  exact challenge60_confinement_quotient_exact secret secretWithin

/-- Whichever square-root sign the host chooses first, its two-lift search
    includes a branch whose bounded logarithm returns the exact quotient. -/
theorem one_of_two_lifts_completes_secret (secret : Nat)
    (secretWithin : secret < challenge60Order)
    (lift : (curve 11279326).Point)
    (sameX : lift.xRep = (secret • challenge60BasePoint).xRep) :
    let residue := candidateOfMask
      (fun modulus => unsignedResidue modulus secret) (correctMask secret)
    let upper := (challenge60Order - 1 - residue) / challenge60AttackModulus
    IncrementalBabyTable.hostBoundedAdditiveLog
      (challenge60AttackModulus • challenge60BasePoint)
      (lift - residue • challenge60BasePoint) upper =
        some (secret / challenge60AttackModulus) ∨
      IncrementalBabyTable.hostBoundedAdditiveLog
        (challenge60AttackModulus • challenge60BasePoint)
        (-lift - residue • challenge60BasePoint) upper =
          some (secret / challenge60AttackModulus) := by
  rcases one_of_two_public_lifts_is_secret secret lift sameX with same | opposite
  · left
    simpa only [same] using correct_mask_completes_secret secret secretWithin
  · right
    simpa only [opposite] using correct_mask_completes_secret secret secretWithin

end Cryptopals.ConcreteChallenge60Recovery
