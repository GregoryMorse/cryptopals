import Solution4_28
import ConcreteDuplicateRSA61Inputs

set_option autoImplicit false
set_option Elab.async false
set_option maxRecDepth 100000
set_option maxHeartbeats 0

/-! Instantiate the existing 80-round SHA-1 and Merkle–Damgård byte-padding
model on Challenge 61's fixed 38-byte message. The Python and C# manual hash
implementations follow this one-block schedule; their platform SHA-1 calls
remain reference alternatives. -/
namespace Cryptopals.ConcreteRSA61SHA1

open Cryptopals.MerkleDamgard
open Cryptopals.SHA1

def messageBytes : List Cryptopals.FixedXor.Byte :=
  Cryptopals.SingleByteXor.ascii "crazy flamboyant for the rap enjoyment"

def expected : Cryptopals.SHA1.State :=
  ⟨#[0x607f4ada, 0x86647d33, 0xdb6560ca, 0x8102bffc, 0x1d05cbe7], by rfl⟩

theorem one_block :
    messageBytes.length = 38 ∧
    (paddedBlocks true messageBytes).length = 1 := by
  decide +kernel

theorem fixed_digest : digest messageBytes = expected := by
  decide +kernel

def digestInteger (state : Cryptopals.SHA1.State) : Nat :=
  state[0].toNat * 2 ^ 128 + state[1].toNat * 2 ^ 96 +
  state[2].toNat * 2 ^ 64 + state[3].toNat * 2 ^ 32 + state[4].toNat

theorem fixed_hash_integer :
    digestInteger (digest messageBytes) =
      ConcreteDuplicateRSA61Inputs.message := by
  rw [fixed_digest]
  decide +kernel

end Cryptopals.ConcreteRSA61SHA1
