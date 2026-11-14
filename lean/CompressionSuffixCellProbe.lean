import CompressionConcreteSuffix

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 8192
set_option maxHeartbeats 0

namespace Cryptopals.CompressionSuffixCellProbe

theorem exact_first_cell : CompressionConcreteSuffix.checkCell 1 0 = true := by decide +kernel

end Cryptopals.CompressionSuffixCellProbe
