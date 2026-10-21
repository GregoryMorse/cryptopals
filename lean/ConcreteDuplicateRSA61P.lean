import ConcreteDuplicateRSA61Inputs

set_option autoImplicit false

namespace Cryptopals.ConcreteDuplicateRSA61P

open ConcreteDuplicateRSA61Inputs

theorem signature_period : (signature : ZMod p) ^ (p - 1) = 1 := by
  decide +kernel

theorem signature_local_log :
    (signature : ZMod p) ^ residueP = (message : ZMod p) := by
  decide +kernel

theorem message_period : (message : ZMod p) ^ (p - 1) = 1 := by
  decide +kernel

end Cryptopals.ConcreteDuplicateRSA61P
