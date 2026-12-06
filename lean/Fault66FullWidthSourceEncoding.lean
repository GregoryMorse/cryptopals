import ConcreteFault66CurveProbe
import Fault66FullWidthSourceCallBudget
import Mathlib.Data.Nat.Size
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! Byte-length facts for the actual Lean encoding used by the pinned
challenge-66 curve probes. Every finite coordinate below `2^128` needs at
most 16 bytes; infinity needs one byte. -/
namespace Cryptopals.Fault66FullWidthSourceEncoding

open Cryptopals.ConcreteFault66CurveProbe
open Cryptopals.Fault66FullWidthSourceCallBudget

private abbrev Point :=
  (Cryptopals.ConcreteCurve.curve 11279326).Point

theorem field_coordinate_at_most_128_bits
    (z : Cryptopals.ConcreteCurve.F) : z.val < 2 ^ 128 := by
  have hz := ZMod.val_lt z
  change z.val < 233970423115425145524320034830162017933 at hz
  have hp : 233970423115425145524320034830162017933 < 2 ^ 128 := by decide
  exact lt_trans hz hp

theorem width_at_most_16 (x y : Nat)
    (hx : x < 2 ^ 128) (hy : y < 2 ^ 128) :
    width x y ≤ 16 := by
  have hm : max x y < 2 ^ 128 := max_lt hx hy
  have hs : Nat.size (max x y) ≤ 128 := Nat.size_le.2 hm
  unfold width
  omega

theorem encoded_point_at_most_33 (x y : Nat)
    (hx : x < 2 ^ 128) (hy : y < 2 ^ 128) :
    (encodePoint x y).length ≤ 33 := by
  have hw := width_at_most_16 x y hx hy
  simp only [encodePoint, integerBytes, List.length_append,
    List.length_cons, List.length_nil, List.length_map,
    List.length_range]
  omega

theorem encoded_pair_sha256_blocks_at_most_two
    (x y u v : Nat)
    (hx : x < 2 ^ 128) (hy : y < 2 ^ 128)
    (hu : u < 2 ^ 128) (hv : v < 2 ^ 128) :
    (Cryptopals.MerkleDamgard.paddedBlocks true
      (encodePair x y u v)).length ≤ 2 := by
  simpa only [encodePair] using
    fault_payload_sha256_block_count (encodePoint x y) (encodePoint u v)
      (encoded_point_at_most_33 x y hx hy)
      (encoded_point_at_most_33 u v hu hv)

theorem encoded_curve_point_at_most_33 (point : Point) :
    (encodeCurvePoint point).length ≤ 33 := by
  cases point with
  | zero => simp [encodeCurvePoint]
  | some x y onCurve =>
      exact encoded_point_at_most_33 x.val y.val
        (field_coordinate_at_most_128_bits x)
        (field_coordinate_at_most_128_bits y)

theorem encoded_curve_pair_sha256_blocks_at_most_two
    (left right : Point) :
    (Cryptopals.MerkleDamgard.paddedBlocks true
      (encodeCurvePair left right)).length ≤ 2 := by
  simpa only [encodeCurvePair] using
    fault_payload_sha256_block_count
      (encodeCurvePoint left) (encodeCurvePoint right)
      (encoded_curve_point_at_most_33 left)
      (encoded_curve_point_at_most_33 right)

end Cryptopals.Fault66FullWidthSourceEncoding
