import ConcreteRSA61TopPowerWork

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 8192
set_option maxHeartbeats 0

/-! Exact original-RSA signing and verification for Challenge 61's fixed
message. The manual square-and-multiply value theorem transports these
`powMod` results to the counted manual route; the library route is a
reference implementation. -/
namespace Cryptopals.ConcreteRSA61OriginalSignature

open Cryptopals.ConcreteRSA61TopPowerWork
open Cryptopals.ModularArithmetic

theorem original_signing_value :
    powMod message originalPrivate originalN = signature := by
  decide +kernel

theorem original_verification_value :
    powMod signature 3 originalN = message := by
  decide +kernel

theorem original_manual_signing_value :
    (Cryptopals.RSA61PowerBitWork.bitCountedPower
      message originalPrivate originalN).1 = signature := by
  rw [Cryptopals.RSA61PowerBitWork.bit_counted_value]
  exact original_signing_value

end Cryptopals.ConcreteRSA61OriginalSignature
