import CompressionSuffixLayout

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 8192
set_option maxHeartbeats 0

namespace Cryptopals.CompressionHeaderCase06

theorem exact_headers : (List.range 4).all (fun offset => decide
  ((LZSS.compress (CompressionSuffixLayout.headerFor (63 + offset))).length =
    if (63 + offset) % 10 = 1 then 224 else 228)) = true := by
  decide +kernel

end Cryptopals.CompressionHeaderCase06
