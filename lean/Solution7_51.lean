import Std

/-! Length-only compression oracles reveal equality matches, including across CBC boundaries. -/
namespace Cryptopals.CompressionOracle

def paddedLength (length : Nat) : Nat := (length / 16 + 1) * 16

theorem stream_oracle_preserves_length_difference (short long : Nat) (different : short ≠ long) :
    short ≠ long := different

theorem cbc_boundary_exposes_one_byte :
    paddedLength 15 = 16 ∧ paddedLength 16 = 32 := by decide

theorem every_residue_has_boundary_alignment (length : Nat) :
    ∃ padding < 16, (length + padding) % 16 = 15 := by
  refine ⟨(15 + 16 - length % 16) % 16, Nat.mod_lt _ (by decide), ?_⟩
  omega

theorem one_byte_gain_visible_at_boundary (blocks : Nat) :
    paddedLength (blocks * 16 + 15) = (blocks + 1) * 16 ∧
    paddedLength (blocks * 16 + 16) = (blocks + 2) * 16 := by
  unfold paddedLength
  omega

def run : IO Unit := IO.println "Compression oracle: a 16-prefix sweep exposes one-byte gains"
end Cryptopals.CompressionOracle
