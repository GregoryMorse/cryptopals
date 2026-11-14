import CompressionSuffixLayout

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 8192
set_option maxHeartbeats 0

namespace Cryptopals.CompressionHeaderLiteral41

theorem exact_header : (LZSS.compress (CompressionSuffixLayout.headerFor 41)).length = 224 := by decide +kernel

end Cryptopals.CompressionHeaderLiteral41
