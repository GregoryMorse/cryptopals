import CompressionConcreteSuffix

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 8192
set_option maxHeartbeats 0

namespace Cryptopals.CompressionSuffixAdmission01

theorem exact_stage : ∀ alignment : Fin 65, CompressionConcreteSuffix.checkCell 1 alignment.val = true := by
  decide +kernel

end Cryptopals.CompressionSuffixAdmission01
