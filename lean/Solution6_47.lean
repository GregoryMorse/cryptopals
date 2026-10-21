import PaddingIntervals

set_option autoImplicit false

namespace Cryptopals.SimplePaddingOracle
open Cryptopals.PaddingIntervals

theorem conforming_initial_interval (message modulus b : Int)
    (range : 0 ≤ message ∧ message < modulus) (accepted : PrefixAccepted message modulus b) :
    Contains (2 * b, 3 * b - 1) message := (prefix_interval _ _ _ range).mp accepted

theorem oracle_refinement_keeps_plaintext (interval : Interval) (message multiplier modulus b : Int)
    (positive : 0 < multiplier) (inside : Contains interval message)
    (accepted : PrefixAccepted (message * multiplier) modulus b) :
    Contains (refineRange interval multiplier ((message * multiplier) / modulus) modulus b) message :=
  refinement_preserves _ _ _ _ _ _ positive inside (euclidean_quotient_witness _ _ _ _ accepted)

theorem strict_separator_not_implied :
    PrefixAccepted 512 65537 256 ∧ 512 % 256 = 0 := by
  unfold PrefixAccepted
  decide +kernel

theorem exact_single_interval_example :
    refineRange (20, 29) 4 1 55 10 = (20, 21) ∧
    refineRange (20, 21) 7 2 55 10 = (20, 19) := by decide +kernel

def run : IO Unit :=
  let narrowed := refineRange (20, 29) 4 1 55 10
  IO.println s!"PKCS#1 oracle interval: [20,29] narrows to [{narrowed.1},{narrowed.2}]"
end Cryptopals.SimplePaddingOracle
