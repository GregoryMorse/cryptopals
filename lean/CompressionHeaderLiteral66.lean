import CompressionSuffixLayout

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 8192
set_option maxHeartbeats 0

namespace Cryptopals.CompressionHeaderLiteral66

theorem exact_header : (LZSS.compress (CompressionSuffixLayout.headerFor 66)).length = 228 := by decide +kernel

end Cryptopals.CompressionHeaderLiteral66
