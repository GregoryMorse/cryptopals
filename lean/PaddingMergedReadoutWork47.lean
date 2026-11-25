import PaddingManyWindowBisection47
import PaddingMergedWindowWidth47
import PaddingWindowWork47

set_option autoImplicit false

namespace Cryptopals.PaddingMergedReadoutWork47

open PaddingIntervals PaddingWindowRefine47 PaddingWindowWork47
open PaddingMergedWindowDomain47 PaddingMergedWindowWidth47
open PaddingManyWindowBisection47

/-- The existing merged refinement followed by the existing signed readout
has an input-only Euclidean-call bound. It retains the exact proposal count,
which can be too large for a practical full-controller resource bound. -/
theorem merged_signed_readout_euclid_calls_le
    (bits readoutMultiplier readoutModulus readoutLower readoutUpper : Nat)
    (intervals : List Interval)
    (refinementMultiplier refinementModulus refinementLower refinementUpper : Int)
    (positive : 0 < readoutModulus)
    (fits : readoutModulus < 2 ^ bits)
    (domain : ValidIntervals intervals)
    (inputUpper : ∀ interval ∈ intervals,
      interval.2 < ((2 ^ bits : Nat) : Int)) :
    signedReadoutEuclidCalls
      (windowRefine intervals refinementMultiplier refinementModulus
        refinementLower refinementUpper)
      readoutMultiplier readoutModulus readoutLower readoutUpper ≤
      (2 * windowProposalCount intervals refinementMultiplier refinementModulus
          refinementLower refinementUpper + bits) *
        (4 * (2 * bits + 1)) := by
  have widths := window_refine_half_open_width bits intervals
    refinementMultiplier refinementModulus refinementLower refinementUpper
    domain inputUpper
  have calls := signed_readout_euclid_calls_le bits bits readoutMultiplier
    readoutModulus readoutLower readoutUpper
    (windowRefine intervals refinementMultiplier refinementModulus
      refinementLower refinementUpper) positive fits widths
  have components := windowRefine_length_le intervals refinementMultiplier
    refinementModulus refinementLower refinementUpper
  have scale :
      2 * (windowRefine intervals refinementMultiplier refinementModulus
        refinementLower refinementUpper).length + bits ≤
      2 * windowProposalCount intervals refinementMultiplier refinementModulus
        refinementLower refinementUpper + bits := by omega
  exact calls.trans (Nat.mul_le_mul_right (4 * (2 * bits + 1)) scale)

end Cryptopals.PaddingMergedReadoutWork47
