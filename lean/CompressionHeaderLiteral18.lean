import CompressionSuffixLayout

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 8192
set_option maxHeartbeats 0

namespace Cryptopals.CompressionHeaderLiteral18

theorem exact_header : (LZSS.compress (CompressionSuffixLayout.headerFor 18)).length = 228 := by decide +kernel

end Cryptopals.CompressionHeaderLiteral18
