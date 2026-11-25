import PaddingMergedWindowDomain47
import PaddingSignedMultiReadout47

set_option autoImplicit false

namespace Cryptopals.PaddingMergedSignedReadout47

open PaddingIntervals PaddingOracleHistory PaddingWindowRefine47
open PaddingMergedWindowDomain47
open PaddingSignedMultiReadout47 PaddingMultiWindowCount47

theorem merged_refinement_domain (intervals : List Interval)
    (refinementMultiplier refinementModulus refinementLower refinementUpper : Int)
    (domain : SignedDomain intervals) :
    SignedDomain (windowRefine intervals refinementMultiplier refinementModulus
      refinementLower refinementUpper) :=
  window_refine_valid intervals refinementMultiplier refinementModulus
    refinementLower refinementUpper domain

theorem merged_refinement_separated (intervals : List Interval)
    (refinementMultiplier refinementModulus refinementLower refinementUpper : Int) :
    SignedSeparated (windowRefine intervals refinementMultiplier refinementModulus
      refinementLower refinementUpper) :=
  window_refine_separated intervals refinementMultiplier refinementModulus
    refinementLower refinementUpper

theorem merged_refinement_readout_sound
    (intervals : List Interval)
    (refinementMultiplier refinementModulus refinementLower refinementUpper : Int)
    (multiplier modulus lower upper candidate : Nat)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus) (domain : SignedDomain intervals)
    (returned :
      signedReadout (windowRefine intervals refinementMultiplier refinementModulus
        refinementLower refinementUpper) multiplier modulus lower upper = some candidate) :
    ContainsAny (windowRefine intervals refinementMultiplier refinementModulus
      refinementLower refinementUpper) (candidate : Int) ∧
      (lower : Int) ≤ ((candidate : Int) * (multiplier : Int)) % (modulus : Int) ∧
      ((candidate : Int) * (multiplier : Int)) % (modulus : Int) ≤ (upper : Int) ∧
      (hitUnion multiplier modulus lower upper
        ((windowRefine intervals refinementMultiplier refinementModulus
          refinementLower refinementUpper).map signedToHalfOpen)).card = 1 :=
  signed_readout_sound _ multiplier modulus lower upper candidate positive
    windowOrdered upperBound
    (merged_refinement_domain intervals refinementMultiplier refinementModulus
      refinementLower refinementUpper domain)
    (merged_refinement_separated intervals refinementMultiplier refinementModulus
      refinementLower refinementUpper) returned

theorem merged_refinement_readout_complete
    (intervals : List Interval)
    (refinementMultiplier refinementModulus refinementLower refinementUpper : Int)
    (multiplier modulus lower upper : Nat)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus) (domain : SignedDomain intervals)
    (one : (hitUnion multiplier modulus lower upper
      ((windowRefine intervals refinementMultiplier refinementModulus
        refinementLower refinementUpper).map signedToHalfOpen)).card = 1) :
    ∃ candidate,
      signedReadout (windowRefine intervals refinementMultiplier refinementModulus
        refinementLower refinementUpper) multiplier modulus lower upper = some candidate ∧
      ContainsAny (windowRefine intervals refinementMultiplier refinementModulus
        refinementLower refinementUpper) (candidate : Int) := by
  obtain ⟨candidate, returned, _, inside⟩ :=
    signed_readout_complete _ multiplier modulus lower upper positive
      windowOrdered upperBound
      (merged_refinement_domain intervals refinementMultiplier refinementModulus
        refinementLower refinementUpper domain)
      (merged_refinement_separated intervals refinementMultiplier refinementModulus
        refinementLower refinementUpper) one
  exact ⟨candidate, returned, inside⟩

/-- A unique-hit readout after one refinement belongs to the original
interval union and satisfies both the refinement and readout windows. -/
theorem merged_refinement_readout_original
    (intervals : List Interval)
    (refinementMultiplier refinementModulus refinementLower refinementUpper : Int)
    (multiplier modulus lower upper candidate : Nat)
    (positiveRefinementMultiplier : 0 < refinementMultiplier)
    (positiveRefinementModulus : 0 < refinementModulus)
    (nonnegativeRefinementLower : 0 ≤ refinementLower)
    (refinementUpperBelow : refinementUpper < refinementModulus)
    (positive : 0 < modulus) (windowOrdered : lower ≤ upper)
    (upperBound : upper < modulus) (domain : SignedDomain intervals)
    (returned :
      signedReadout (windowRefine intervals refinementMultiplier refinementModulus
        refinementLower refinementUpper) multiplier modulus lower upper = some candidate) :
    ContainsAny intervals (candidate : Int) ∧
      refinementLower ≤ ((candidate : Int) * refinementMultiplier) % refinementModulus ∧
      ((candidate : Int) * refinementMultiplier) % refinementModulus ≤ refinementUpper ∧
      (lower : Int) ≤ ((candidate : Int) * (multiplier : Int)) % (modulus : Int) ∧
      ((candidate : Int) * (multiplier : Int)) % (modulus : Int) ≤ (upper : Int) := by
  have result := merged_refinement_readout_sound intervals
    refinementMultiplier refinementModulus refinementLower refinementUpper
    multiplier modulus lower upper candidate positive windowOrdered upperBound
    domain returned
  have original := (windowRefine_residue_iff intervals refinementMultiplier
    refinementModulus refinementLower refinementUpper (candidate : Int)
    positiveRefinementMultiplier positiveRefinementModulus
    (by omega) nonnegativeRefinementLower refinementUpperBelow).mp result.1
  exact ⟨original.1, original.2.1, original.2.2,
    result.2.1, result.2.2.1⟩

end Cryptopals.PaddingMergedSignedReadout47
