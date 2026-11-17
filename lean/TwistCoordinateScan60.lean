import TwistCoordinateFiber60
import TwistReadoutScan60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistCoordinateScan60
open QuadraticTwistProjective TwistCoordinateFiber60

variable {K : Type} [Field K] [DecidableEq K] (c d : K)

theorem scalar_period (base : Point c d) (order scalar : Nat)
    (period : order • base = 0) : order • (scalar • base) = 0 := by
  rw [← mul_nsmul, Nat.mul_comm scalar order, mul_nsmul, period, nsmul_zero]

/-- All equal-coordinate cases are deterministic sign ambiguities; they
must not be counted as improbable KDF or MAC collisions. -/
theorem wrong_half_coordinate (base : Point c d) (order secret guess : Nat)
    (unit : d ≠ 0) (positive : 0 < order) (odd : order % 2 = 1)
    (exactOrder : addOrderOf base = order) (within : guess < order / 2 + 1)
    (wrong : guess ≠ TwistUnsignedOracle.unsignedResidue order secret) :
    decoded c d (guess • base) ≠ decoded c d (secret • base) := by
  have period : order • base = 0 := by
    rw [← exactOrder]
    exact addOrderOf_nsmul_eq_zero base
  intro same
  have guessWithin : guess < order := by omega
  have signs := TwistUnsignedOracle.tag_match_has_signed_residue base order secret guess
    (decoded c d) positive exactOrder guessWithin
    (fun left right _ _ matching =>
      (decoded_eq_iff_sign c d order _ _ unit odd
        (scalar_period c d base order left period)
        (scalar_period c d base order right period)).mp matching) same
  have residueWithin := Nat.mod_lt secret positive
  apply wrong
  unfold TwistUnsignedOracle.unsignedResidue
  rcases signs with same | opposite
  · rw [same] at within ⊢
    exact (min_eq_left (by omega)).symm
  · rw [opposite] at within ⊢
    exact (min_eq_right (by omega)).symm

theorem computed_scan {Tag : Type} [DecidableEq Tag] (base : Point c d)
    (order secret : Nat) (encode : K → Tag) (observed : Tag)
    (unit : d ≠ 0) (positive : 0 < order) (odd : order % 2 = 1)
    (exactOrder : addOrderOf base = order)
    (honest : observed = encode (decoded c d (secret • base)))
    (separated : ∀ guess < order / 2 + 1,
      decoded c d (guess • base) ≠ decoded c d (secret • base) →
      encode (decoded c d (guess • base)) ≠ encode (decoded c d (secret • base))) :
    (TwistReadoutScan60.scanFrom (fun guess => encode (decoded c d (guess • base)))
      observed (TwistReadoutScan60.halfBudget order) 0).1 =
        some (TwistUnsignedOracle.unsignedResidue order secret) := by
  apply TwistReadoutScan60.group_scan_unsigned base order secret
    (fun point => encode (decoded c d point)) observed positive exactOrder
    (fun point => congrArg encode (decoded_neg c d point)) honest
  intro guess within wrong
  rw [honest]
  exact separated guess within
    (wrong_half_coordinate c d base order secret guess unit positive odd exactOrder within wrong)

end Cryptopals.TwistCoordinateScan60
