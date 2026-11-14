import CompressionSuffixLayout

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 8192
set_option maxHeartbeats 0

namespace Cryptopals.CompressionHeaderProbe

theorem exact_header_15 :
    (LZSS.compress (CompressionSuffixLayout.headerFor 15)).length = 228 := by decide +kernel

end Cryptopals.CompressionHeaderProbe
