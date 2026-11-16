import StreamEditEntry
import IVKeyEntry
import LengthExtensionEntry
import TimingEntry

set_option autoImplicit false

/-! The seven deterministic Set 4 failure events are empty on their
admitted domains. The separate TimingProbabilityEntry retains the complete
noisy source-word law without importing it into this elementary ledger. -/
namespace Cryptopals.Set4ChallengeLedger
open FixedXor
abbrev Block := CBC.Block

def Bad25 (stream : Nat → Byte) (plaintext : List Byte) (cap : Nat) : Prop :=
  StreamEditEntry.recover
    (StreamEditEntry.zeroWindow (StreamEditEntry.modelEdit stream (CTR.applyStream stream 0 plaintext)))
    cap (CTR.applyStream stream 0 plaintext) ≠ some plaintext

theorem no_bad_25 (stream : Nat → Byte) (plaintext : List Byte) (cap : Nat)
    (positive : 0 < cap) : ¬Bad25 stream plaintext cap := by
  intro failed
  exact failed (StreamEditEntry.complete_chunked_recovery stream plaintext cap positive)

def Bad26 (stream : Nat → Byte) (left known desired right : List Byte) : Prop :=
  CTR.applyStream stream 0
    (CTR.applyStream stream 0 left ++
      StreamEditEntry.forgeWindow (CTR.applyStream stream left.length known) known desired ++
      CTR.applyStream stream (left.length + known.length) right) ≠ left ++ desired ++ right

theorem no_bad_26 (stream : Nat → Byte) (left known desired right : List Byte)
    (lengths : known.length = desired.length) : ¬Bad26 stream left known desired right := by
  intro failed
  exact failed (StreamEditEntry.complete_same_position_change stream left known desired right lengths)

def Bad27 (oracle : IVKeyEntry.Leak) (key first tail₁ tail₂ : Block) : Prop :=
  IVKeyEntry.recover oracle first tail₁ tail₂ ≠ some key

theorem no_bad_27 (oracle : IVKeyEntry.Leak) (key first tail₁ tail₂ : Block)
    (honest : IVKeyEntry.Honest oracle key)
    (padding : PaddingOracle.validSuffix (CBC.xorBlock (AES128.decrypt key tail₂) tail₁)) :
    ¬Bad27 oracle key first tail₁ tail₂ := by
  intro failed
  exact failed (IVKeyEntry.complete_two_query_recovery oracle key first tail₁ tail₂ honest padding)

def Bad28 (key message : List Byte) : Prop :=
  SHA1.prefixMac key message ≠ SHA1.digest (key ++ message) ∨
    (key.length + message.length + (MerkleDamgard.glue true (key.length + message.length)).length) % 64 ≠ 0

theorem no_bad_28 (key message : List Byte) : ¬Bad28 key message := by
  rintro (wrong | unaligned)
  · exact wrong rfl
  · exact unaligned (MerkleDamgard.padded_length_aligned true (key.length + message.length))

def Bad29 (verify : LengthExtensionEntry.Forgery SHA1.State → Bool) (publicState : SHA1.State)
    (key message suffix : List Byte) (guesses : List Nat) : Prop :=
  ¬∃ answer, LengthExtensionEntry.sha1Search verify publicState message suffix guesses = some answer ∧
    SHA1.prefixMac key answer.payload = answer.tag ∧ answer.payload ≠ message ∧
    ∃ guess ∈ guesses, answer = LengthExtensionEntry.sha1Candidate publicState message suffix guess

theorem no_bad_29 (verify : LengthExtensionEntry.Forgery SHA1.State → Bool) (publicState : SHA1.State)
    (key message suffix : List Byte) (guesses : List Nat)
    (observed : publicState = SHA1.prefixMac key message)
    (honest : ∀ candidate, verify candidate = true ↔ SHA1.prefixMac key candidate.payload = candidate.tag)
    (inside : key.length ∈ guesses) : ¬Bad29 verify publicState key message suffix guesses := by
  intro failed
  obtain ⟨answer, found, _⟩ := LengthExtensionEntry.sha1_complete verify publicState key message suffix guesses observed honest inside
  have result := LengthExtensionEntry.sha1_returned_full_result verify publicState key message suffix guesses answer honest found
  exact failed ⟨answer, found, result.2.1, result.2.2, result.1⟩

def Bad30 (verify : LengthExtensionEntry.Forgery MD4.State → Bool) (publicState : MD4.State)
    (key message suffix : List Byte) (guesses : List Nat) : Prop :=
  ¬∃ answer, LengthExtensionEntry.md4Search verify publicState message suffix guesses = some answer ∧
    MD4.digest (key ++ answer.payload) = answer.tag ∧ answer.payload ≠ message ∧
    ∃ guess ∈ guesses, answer = LengthExtensionEntry.md4Candidate publicState message suffix guess

theorem no_bad_30 (verify : LengthExtensionEntry.Forgery MD4.State → Bool) (publicState : MD4.State)
    (key message suffix : List Byte) (guesses : List Nat)
    (observed : publicState = MD4.digest (key ++ message))
    (honest : ∀ candidate, verify candidate = true ↔ MD4.digest (key ++ candidate.payload) = candidate.tag)
    (inside : key.length ∈ guesses) : ¬Bad30 verify publicState key message suffix guesses := by
  intro failed
  obtain ⟨answer, found, _⟩ := LengthExtensionEntry.md4_complete verify publicState key message suffix guesses observed honest inside
  have result := LengthExtensionEntry.md4_returned_full_result verify publicState key message suffix guesses answer honest found
  exact failed ⟨answer, found, result.2.1, result.2.2, result.1⟩

def Bad31 (oracle : List Byte → Int) (verify : List Byte → Bool) (expected : List Byte) : Prop :=
  TimingEntry.decision verify (TimingEntry.idealScore oracle 20) 20 ≠ some expected ∨
    TimingEntry.fullScanQueries 20 ≠ 5121

theorem no_bad_31 (oracle : List Byte → Int) (verify : List Byte → Bool)
    (expected : List Byte) (baseline delay : Nat) (positive : 0 < delay)
    (timing : ∀ candidate, oracle candidate = (HMACTiming.elapsed expected candidate baseline delay : Int))
    (verification : ∀ candidate, verify candidate = true ↔ candidate = expected)
    (tagLength : expected.length = 20) : ¬Bad31 oracle verify expected := by
  rintro (wrong | cost)
  · exact wrong (TimingEntry.ideal_complete oracle verify 20 expected baseline delay positive timing verification tagLength.symm)
  · exact cost TimingEntry.twenty_byte_scan_queries

end Cryptopals.Set4ChallengeLedger
