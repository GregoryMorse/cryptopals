import Solution1_3

namespace Cryptopals.DetectXor
open Cryptopals.FixedXor Cryptopals.SingleByteXor Cryptopals.Search

structure Candidate where
  lineIndex : Nat
  key : Byte
  plaintext : List Byte
  deriving DecidableEq

def candidates (lines : List (List Byte)) : List Candidate :=
  lines.zipIdx.map fun (data, index) =>
    let key := recover data
    ⟨index, key, singleByteXor data key⟩

def normalizedScore (candidate : Candidate) : Rat :=
  mkRat (englishScore candidate.plaintext) candidate.plaintext.length

theorem normalizedScore_lt_iff_cross (a b : Candidate)
    (ha : 0 < a.plaintext.length) (hb : 0 < b.plaintext.length) :
    normalizedScore a < normalizedScore b ↔
      englishScore a.plaintext * (b.plaintext.length : Int) <
        englishScore b.plaintext * (a.plaintext.length : Int) := by
  have haR : (0 : Rat) < (a.plaintext.length : Rat) := by exact_mod_cast ha
  have hbR : (0 : Rat) < (b.plaintext.length : Rat) := by exact_mod_cast hb
  unfold normalizedScore
  rw [Rat.mkRat_eq_div, Rat.mkRat_eq_div]
  rw [← Rat.mul_lt_mul_right haR, ← Rat.mul_lt_mul_right hbR]
  simp only [Rat.div_mul_cancel (Rat.ne_of_gt haR)]
  rw [Rat.mul_assoc, Rat.mul_comm (a.plaintext.length : Rat)
    (b.plaintext.length : Rat), ← Rat.mul_assoc]
  rw [Rat.div_mul_cancel (Rat.ne_of_gt hbR)]
  norm_cast

def detect (first : Candidate) (rest : List Candidate) : Candidate :=
  bestBy normalizedScore first rest

theorem detect_keeps_earlier_on_tie (first later : Candidate)
    (h : normalizedScore later ≤ normalizedScore first) :
    detect first [later] = first := by
  simp [detect, bestBy, Rat.not_lt.mpr h]

theorem detected_ge_every_line (first candidate : Candidate) (rest : List Candidate)
    (member : candidate ∈ first :: rest) :
    normalizedScore candidate ≤ normalizedScore (detect first rest) := by
  rcases List.mem_cons.mp member with same | later
  · subst candidate
    exact best_ge_initial normalizedScore rest first
  · exact best_ge_member normalizedScore rest first candidate later

theorem detected_is_input (first : Candidate) (rest : List Candidate) :
    detect first rest ∈ first :: rest := by
  rcases best_is_candidate normalizedScore rest first with same | member
  · exact List.mem_cons.mpr (Or.inl same)
  · exact List.mem_cons.mpr (Or.inr member)

theorem detects_unique_winner (first winner : Candidate) (rest : List Candidate)
    (member : winner ∈ rest)
    (unique : ∀ other, other ≠ winner → normalizedScore other < normalizedScore winner) :
    detect first rest = winner :=
  best_recovers_unique normalizedScore rest first winner member unique

def detectLines (lines : List (List Byte)) : Option Candidate :=
  if [] ∈ lines then none
  else match candidates lines with
    | [] => none
    | first :: rest => some (detect first rest)

theorem rejects_no_lines : detectLines [] = none := by
  simp [detectLines, candidates]

theorem rejects_empty_line (lines : List (List Byte)) (empty : [] ∈ lines) :
    detectLines lines = none := by simp [detectLines, empty]

def winningHex := "7b5a4215415d544115415d5015455447414c155c46155f4058455c5b523f"
theorem challenge4_winning_decryption :
    singleByteXor ((decode winningHex).getD []) 0x35
      = ascii "Now that the party is jumping\n" := by decide

-- The dataset is checked separately. Theorems above certify selection, not that
-- every English plaintext can be identified from ciphertext alone.
-- video:program-entry:start
def run : IO Unit := do
  let data := (decode winningHex).getD []
  let key := recover data
  let plaintext := singleByteXor data key
  unless key == 0x35 && plaintext == ascii "Now that the party is jumping\n" do
    throw (IO.userError "Challenge 4 winning-line example failed")
  IO.println s!"Key: 0x{encode [key]}"
  IO.print (String.ofList (plaintext.map fun b => Char.ofNat b.toNat))
-- video:program-entry:end

end Cryptopals.DetectXor
