import Fault66CurvePairFixedFraming
import Fault66SHA256Work

set_option autoImplicit false

/-! Transfer the previously audited two-block SHA-256 price to the new
injective fixed-width point-pair byte encoding. -/
namespace Cryptopals.Fault66FixedSHA256Work

open Cryptopals.Fault66CurvePairFixedFraming
open Cryptopals.Fault66SHA256Work

private abbrev Point := (Cryptopals.ConcreteCurve.curve 11279326).Point

theorem fixed_pair_price (left right : Point) :
    (countedDigest (curvePairBytes (left, right))).2 + framingPrice ≤
      twoBlockHashPrice := by
  rw [counted_digest_cost]
  have blocks := curve_pair_sha256_blocks_at_most_two (left, right)
  exact Nat.add_le_add_right
    (Nat.mul_le_mul_right compressPrice blocks) framingPrice

end Cryptopals.Fault66FixedSHA256Work
