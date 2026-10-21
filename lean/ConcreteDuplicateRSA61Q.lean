import ConcreteDuplicateRSA61Inputs

set_option autoImplicit false

namespace Cryptopals.ConcreteDuplicateRSA61Q

open ConcreteDuplicateRSA61Inputs

theorem signature_period : (signature : ZMod q) ^ (q - 1) = 1 := by
  decide +kernel

theorem signature_local_log :
    (signature : ZMod q) ^ residueQ = (message : ZMod q) := by
  decide +kernel

theorem message_period : (message : ZMod q) ^ (q - 1) = 1 := by
  decide +kernel

end Cryptopals.ConcreteDuplicateRSA61Q
