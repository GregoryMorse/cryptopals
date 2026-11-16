import Solution1_3

namespace Cryptopals.RepeatingXor
open Cryptopals.FixedXor Cryptopals.SingleByteXor

def xorStream (stream : Nat → Byte) (offset : Nat) : List Byte → List Byte
  | [] => []
  | byte :: rest => (byte ^^^ stream offset) :: xorStream stream (offset + 1) rest

theorem xorStream_twice (stream : Nat → Byte) (offset : Nat) (data : List Byte) :
    xorStream stream offset (xorStream stream offset data) = data := by
  induction data generalizing offset with
  | nil => rfl
  | cons byte rest ih =>
      simp only [xorStream, xor_twice, ih]

theorem xorStream_length (stream : Nat → Byte) (offset : Nat) (data : List Byte) :
    (xorStream stream offset data).length = data.length := by
  induction data generalizing offset with
  | nil => rfl
  | cons byte rest ih => simp [xorStream, ih]

theorem xorStream_append (stream : Nat → Byte) (offset : Nat) (left right : List Byte) :
    xorStream stream offset (left ++ right)
      = xorStream stream offset left ++ xorStream stream (offset + left.length) right := by
  induction left generalizing offset with
  | nil => simp [xorStream]
  | cons byte rest ih =>
      simp [xorStream, ih, Nat.add_assoc, Nat.add_comm]

def keyStream (key : List Byte) (offset : Nat) : Byte :=
  key.getD (offset % key.length) 0

theorem keyStream_periodic (key : List Byte) (offset : Nat) :
    keyStream key (offset + key.length) = keyStream key offset := by
  simp [keyStream]

def repeatingKeyXor (data key : List Byte) (offset : Nat := 0) : Option (List Byte) :=
  if key = [] then none else some (xorStream (keyStream key) offset data)

theorem rejects_empty_key (data : List Byte) :
    repeatingKeyXor data [] = none := by simp [repeatingKeyXor]

theorem repeatingKeyXor_twice (data key : List Byte) (offset : Nat) (nonempty : key ≠ []) :
    (repeatingKeyXor data key offset).bind
      (fun encrypted => repeatingKeyXor encrypted key offset) = some data := by
  simp [repeatingKeyXor, nonempty, xorStream_twice]

def plaintext := ascii "Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal"
def key := ascii "ICE"
def expectedHex :=
  "0b3637272a2b2e63622c2e69692a23693a2a3c6324202d623d63343c2a26226324272765272" ++
  "a282b2f20430a652e2c652a3124333a653e2b2027630c692b20283165286326302e27282f"

set_option maxRecDepth 100000 in
theorem challenge5_correct :
    (repeatingKeyXor plaintext key).map encode = some expectedHex := by decide

-- video:program-entry:start
def run : IO Unit := do
  match (repeatingKeyXor plaintext key).map encode with
  | some answer =>
      unless answer == expectedHex do
        throw (IO.userError "Challenge 5 model example failed")
      IO.println answer
  | none => throw (IO.userError "Invalid repeating XOR key")
-- video:program-entry:end

end Cryptopals.RepeatingXor
