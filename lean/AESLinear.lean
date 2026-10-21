import Solution1_2

-- Proof decomposition adapted from CryptoQUBO; see THIRD_PARTY.md.
-- ac_nf0 and cancellation construct kernel-checked proofs without native checking.
namespace Cryptopals.AES128
open Cryptopals.FixedXor
abbrev Column := Byte × Byte × Byte × Byte

def xtime (value : Byte) : Byte :=
  (value <<< 1) ^^^ (if value.getLsbD 7 then 0x1b else 0)

theorem xor_shuffle (a b c d : Byte) :
    (a ^^^ b) ^^^ (c ^^^ d) = (a ^^^ c) ^^^ (b ^^^ d) := by ac_rfl

theorem xor_cancel (a b : Byte) : a ^^^ (a ^^^ b) = b := by
  rw [← BitVec.xor_assoc]
  simp

theorem xtime_xor (a b : Byte) : xtime (a ^^^ b) = xtime a ^^^ xtime b := by
  have carry :
      (if (a ^^^ b).getLsbD 7 then (0x1b : Byte) else 0) =
        (if a.getLsbD 7 then 0x1b else 0) ^^^ (if b.getLsbD 7 then 0x1b else 0) := by
    rw [BitVec.getLsbD_xor]
    cases a.getLsbD 7 <;> cases b.getLsbD 7 <;> decide
  unfold xtime
  rw [BitVec.shiftLeft_xor_distrib, carry]
  exact xor_shuffle _ _ _ _

def mul9 (v : Byte) := xtime (xtime (xtime v)) ^^^ v
def mul11 (v : Byte) := xtime (xtime (xtime v)) ^^^ xtime v ^^^ v
def mul13 (v : Byte) := xtime (xtime (xtime v)) ^^^ xtime (xtime v) ^^^ v
def mul14 (v : Byte) := xtime (xtime (xtime v)) ^^^ xtime (xtime v) ^^^ xtime v

def mixColumn (column : Column) : Column :=
  let (a, b, c, d) := column
  (xtime a ^^^ xtime b ^^^ b ^^^ c ^^^ d,
   a ^^^ xtime b ^^^ xtime c ^^^ c ^^^ d,
   a ^^^ b ^^^ xtime c ^^^ xtime d ^^^ d,
   xtime a ^^^ a ^^^ b ^^^ c ^^^ xtime d)

def invMixColumn (column : Column) : Column :=
  let (a, b, c, d) := column
  (mul14 a ^^^ mul11 b ^^^ mul13 c ^^^ mul9 d,
   mul9 a ^^^ mul14 b ^^^ mul11 c ^^^ mul13 d,
   mul13 a ^^^ mul9 b ^^^ mul14 c ^^^ mul11 d,
   mul11 a ^^^ mul13 b ^^^ mul9 c ^^^ mul14 d)

theorem invMixColumn_mixColumn (column : Column) :
    invMixColumn (mixColumn column) = column := by
  rcases column with ⟨a, b, c, d⟩
  simp only [mixColumn, invMixColumn, mul9, mul11, mul13, mul14]
  apply Prod.ext
  · dsimp only
    simp only [xtime_xor]
    ac_nf0
    simp only [BitVec.xor_self, BitVec.xor_zero]
  · apply Prod.ext
    · dsimp only
      simp only [xtime_xor]
      ac_nf0
      simp only [xor_cancel, BitVec.xor_self, BitVec.xor_zero]
    · apply Prod.ext <;> dsimp only <;> simp only [xtime_xor] <;> ac_nf0 <;>
        simp only [xor_cancel, BitVec.xor_self, BitVec.xor_zero]

end Cryptopals.AES128
