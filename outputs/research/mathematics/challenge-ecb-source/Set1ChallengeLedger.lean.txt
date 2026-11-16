import RepeatingXorSearch
import Solution1_7
import EcbLineRanking

set_option autoImplicit false

/-! Empty whole bad events for the manual mathematical routes. Every
data-admission condition is explicit. No probability distribution for English
text, heuristic size retention or mode identification is asserted. -/
namespace Cryptopals.Set1ChallengeLedger

open FixedXor SingleByteXor Set1Entry

def Bad1 (text : String) (bytes : List Nat) : Prop :=
  (HexToBase64.hexToBase64 text).bind (fun output => HexToBase64.decode64 output.toList) ≠ some bytes

theorem no_bad_1 (text : String) (bytes : List Nat) (parsed : decodeHex text.toList = some bytes) :
    ¬Bad1 text bytes := by
  intro failed
  exact failed (hex_conversion_lossless text bytes parsed)

def Bad2 (left right : List Byte) : Prop :=
  xorHex (encode left) (encode right) ≠ some (encode (xorBytes left right))

theorem no_bad_2 (left right : List Byte) (sameLength : left.length = right.length) :
    ¬Bad2 left right := by
  intro failed
  exact failed (fixed_xor_formatted left right sameLength)

def Bad3 (data : List Byte) (key : Byte) : Prop := SingleByteXor.recover data ≠ key

theorem no_bad_3 (data : List Byte) (key : Byte)
    (unique : ∀ candidate, candidate ≠ key → score data candidate < score data key) :
    ¬Bad3 data key := by
  intro failed
  exact failed (recover_if_unique data key unique)

def Bad4 (lines : List (List Byte)) (data : List Byte) (index : Nat) (key : Byte) : Prop :=
  DetectXor.detectLines lines ≠ some (lineCandidate data index key)

theorem no_bad_4 (lines : List (List Byte)) (nonempty : lines ≠ []) (valid : [] ∉ lines)
    (data : List Byte) (index : Nat) (key : Byte) (present : (data, index) ∈ lines.zipIdx)
    (unique : ∀ otherData otherIndex, (otherData, otherIndex) ∈ lines.zipIdx → ∀ otherKey : Byte,
      lineCandidate otherData otherIndex otherKey ≠ lineCandidate data index key →
        DetectXor.normalizedScore (lineCandidate otherData otherIndex otherKey) <
          DetectXor.normalizedScore (lineCandidate data index key)) :
    ¬Bad4 lines data index key := by
  intro failed
  exact failed (detect_lines_recovers_unique lines nonempty valid data index key present unique)

def Bad5 (data key : List Byte) (offset : Nat) : Prop :=
  (RepeatingXor.repeatingKeyXor data key offset).bind
      (fun encrypted => RepeatingXor.repeatingKeyXor encrypted key offset) ≠ some data

theorem no_bad_5 (data key : List Byte) (offset : Nat) (nonempty : key ≠ []) :
    ¬Bad5 data key offset := by
  intro failed
  exact failed (RepeatingXor.repeatingKeyXor_twice data key offset nonempty)

structure Domain6 (settings : RepeatingXorSizes.Settings) (plaintext key data : List Byte) : Prop where
  positive : 0 < settings.retainedSizes
  encrypted : data = RepeatingXor.xorStream (RepeatingXor.keyStream key) 0 plaintext
  sizeRetained : ∃ entry ∈ RepeatingXorSizes.retained settings data, entry.size = key.length
  columns : ∀ index : Fin key.length, ∀ other : Byte, other ≠ key[index.val] →
    score (RepeatingXorSearch.columnData data key.length index.val) other <
      score (RepeatingXorSearch.columnData data key.length index.val) key[index.val]
  separation : ∀ entry ∈ RepeatingXorSizes.retained settings data,
    (RepeatingXorSearch.makeCandidate data entry).key ≠ RepeatingXorPeriod.normalize key →
      RepeatingXorSearch.candidateScore (RepeatingXorSearch.makeCandidate data entry) <
        mkRat (englishScore plaintext) plaintext.length

def Bad6 (settings : RepeatingXorSizes.Settings) (plaintext key data : List Byte) : Prop :=
  ¬∃ output, RepeatingXorSearch.recover settings data = some output ∧
    output.key = RepeatingXorPeriod.normalize key ∧ output.plaintext = plaintext

theorem no_bad_6 (settings : RepeatingXorSizes.Settings) (plaintext key data : List Byte)
    (domain : Domain6 settings plaintext key data) : ¬Bad6 settings plaintext key data := by
  intro failed
  exact failed (RepeatingXorSearch.recovered_true_plaintext settings plaintext key domain.positive
    data domain.encrypted domain.sizeRetained domain.columns domain.separation)

def Bad7 (key : ECB.Block) (plaintext : List ECB.Block) : Prop :=
  ECB.decrypt key (ECB.encrypt key plaintext) ≠ plaintext

theorem no_bad_7 (key : ECB.Block) (plaintext : List ECB.Block) : ¬Bad7 key plaintext := by
  intro failed
  exact failed (ECB.decrypt_encrypt key plaintext)

def Good8 (lines : List String) (output : List EcbLineRanking.Candidate) : Prop :=
  EcbLineRanking.Ordered output ∧ output.length ≤ lines.length ∧
    (∀ entry, entry ∈ output ↔ ∃ row ∈ lines.zipIdx,
      EcbLineRanking.parseLine row = some entry ∧ 0 < entry.collisionPairs) ∧
    (∀ entries, EcbLineRanking.parseAll lines.zipIdx = some entries → ∀ score,
      EcbLineRanking.bucket score output = EcbLineRanking.bucket score (EcbLineRanking.positive entries))

def Bad8 (lines : List String) : Prop :=
  ¬∃ output, EcbLineRanking.detect lines = some output ∧ Good8 lines output

theorem no_bad_8 (lines : List String) (valid : EcbLineRanking.ValidInput lines) : ¬Bad8 lines := by
  intro failed
  obtain ⟨entries, parsed⟩ := EcbLineRanking.parseAll_total lines.zipIdx valid
  have whole := EcbLineRanking.detect_whole lines entries parsed
  apply failed
  refine ⟨EcbLineRanking.rank (EcbLineRanking.positive entries), whole.1,
    whole.2.1, whole.2.2.1, whole.2.2.2.1, ?_⟩
  intro other otherParsed score
  have same := Option.some.inj (parsed.symm.trans otherParsed)
  subst other
  exact whole.2.2.2.2 score

end Cryptopals.Set1ChallengeLedger
