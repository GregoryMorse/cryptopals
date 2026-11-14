import CompressionSuffixLayout

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 8192
set_option maxHeartbeats 0

namespace Cryptopals.CompressionHeaderCase02

theorem exact_headers : (List.range 8).all (fun offset => decide
  ((LZSS.compress (CompressionSuffixLayout.headerFor (31 + offset))).length =
    if (31 + offset) % 10 = 1 then 224 else 228)) = true := by
  decide +kernel

end Cryptopals.CompressionHeaderCase02
