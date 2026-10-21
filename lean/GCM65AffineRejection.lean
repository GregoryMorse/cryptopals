import GCM65ByteEncoding

/-! Concrete nonzero residual of the published Challenge 65 affine attempt.
The host receipt supplies the candidate tweak and these fifteen unforced
matrix rows; the rank and source-to-row computation remain separate gates. -/
namespace Cryptopals.GCMLengthExtension

def officialAuthenticationKey : BitVec 128 :=
  0x9E1B13854681F2F641DAF1E1ECDC8563

/-- Rows 17 through 31 of `mapForTweak(tweak) XOR lengthDeltaMap`, ordered
from least to most significant tag bit. Rows 0 through 16 are zero. -/
def officialRemainingRows : List (BitVec 128) :=
  [0xB2C1ED6AEB5F11242E36DB8723F8768A,
   0x710A7D87E5C9BC05B23B69A21FD8E0B8,
   0xC65D916FD6DEB1B0585BA834015276F9,
   0xA670D289A9C1F42EE6AAC658F7B03B76,
   0x713BB8316DFA7F1EDA7751F3B79CEE41,
   0x14BFEFECCA0101363795106F3884A03C,
   0xD63956DDBB99050F0B1F1950808DA350,
   0x06355880F70C162398060BF552ABB749,
   0x1264F34938B5E253CFD3A32CFAA8AB07,
   0x05FCFFF69E460ADCA14B9363854F82FA,
   0xCA1742D168643D1BF8B90F949B9EE88E,
   0xAE56B606A1A3098D482DDD9163DB56F2,
   0x57F71A78F5836185AFBFEFA705B0DD4D,
   0x82EF98A893B72EFBCAB8FECD9CE59100,
   0xCA02CDC352F233819ABEA1CCC4C8FC92]

def rowParity (row key : BitVec 128) : Nat :=
  ((row &&& key).cpop.toNat) % 2

/-- Source `apply_rows` packs row parities low-bit first. The first seventeen
rows are already proved zero by the host receipt. -/
def residualFromRemaining (rows : List (BitVec 128)) (key : BitVec 128) : Nat :=
  ((rows.map (rowParity · key)).reverse.foldl (fun value bit => 2 * value + bit) 0)
    * 2 ^ 17

theorem official_remaining_row_count : officialRemainingRows.length = 15 := by
  decide

theorem official_affine_residual :
    residualFromRemaining officialRemainingRows officialAuthenticationKey =
      0x13A00000 := by decide +kernel

theorem official_affine_rejected :
    residualFromRemaining officialRemainingRows officialAuthenticationKey ≠ 0 := by
  rw [official_affine_residual]
  decide

end Cryptopals.GCMLengthExtension
