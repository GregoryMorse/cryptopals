import GF128Bit

set_option autoImplicit false

/-! A finite basis witness for the Challenge 65 length-change map. Keeping
this certificate in the core bit model avoids importing the large affine
solver merely to evaluate one output coordinate. -/
namespace Cryptopals.GCM65LengthDeltaBitWitness

theorem length_delta_basis_bit :
    (GF128Bit.multiply (GF128Bit.blockToField 0x1FFFFC0)
      ((1 : GF128Bit.Word) <<< 7)).getLsbD 0 = true := by
  decide +kernel

end Cryptopals.GCM65LengthDeltaBitWitness
