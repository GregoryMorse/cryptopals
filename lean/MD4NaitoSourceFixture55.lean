import MD4C6ShieldSource55
import MD4NaitoFallback55

set_option autoImplicit false

namespace Cryptopals.MD4NaitoSourceFixture55

abbrev Block := Vector (BitVec 32) 16

/-- Naito's published random starting block with its first input bit flipped.
    The two host stage observers replay this exact byte sequence. -/
def source : Block :=
  ⟨#[0x24ce9d36, 0xde4dfca0, 0xa3b88fc3, 0x9c9f9e5c,
     0x92ee86ad, 0xa2c9e8b0, 0x88f3a020, 0xc5368a69,
     0x0e503cc8, 0x0c2368f9, 0x78ff57bf, 0x21a1762a,
     0xd018afb8, 0xdaa431e9, 0x308bf382, 0x806a18a1], by decide⟩

def firstRound : Block :=
  ⟨#[0x24ce9d36, 0x5e4dfc60, 0x33b88fc3, 0x9c98be5c,
     0x92ee633d, 0xa2cdacb0, 0x88f39aca, 0x1f36925f,
     0x0e8abec8, 0x0be75759, 0x06ab3306, 0x81a173ab,
     0x9e6125af, 0x61606463, 0x30897682, 0x006a08a5], by decide⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem source_first_round_exact :
    Cryptopals.MD4FirstMiddleTail55.firstRoundSource source = firstRound := by
  decide +kernel

def afterA5 : Block :=
  ⟨#[0x348b9d36, 0x602dfc60, 0xb5b88fc3, 0x1c90be5c,
     0x1506633d, 0xa2cdacb0, 0x88f39aca, 0x1f36925f,
     0x0e8abec8, 0x0be75759, 0x06ab3306, 0x81a173ab,
     0x9e6125af, 0x61606463, 0x30897682, 0x006a08a5], by decide⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem source_after_a5_exact :
    Cryptopals.MD4A5FullLoop55.runA5
      (Cryptopals.MD4FirstMiddleTail55.firstRoundSource source) = afterA5 := by
  rw [source_first_round_exact]
  decide +kernel

def beforeC5 : Block :=
  ⟨#[0x348b9d36, 0x602dfca0, 0xb5b88fc3, 0x1c90be5c,
     0x15a6433d, 0x9dcd8cb0, 0x84f39aca, 0x1b36925f,
     0x098abec8, 0x0be75759, 0x06ab3306, 0x81a173ab,
     0x9e6125af, 0x61606463, 0x30897682, 0x006a08a5], by decide⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem source_before_c5_exact :
    Cryptopals.MD4C6ShieldSource55.beforeC5Source source = beforeC5 := by
  unfold Cryptopals.MD4C6ShieldSource55.beforeC5Source
  rw [source_after_a5_exact]
  decide +kernel

def afterC5Bit26 : Block :=
  ⟨#[0x348b9d36, 0x602dfca0, 0xb5b88fc3, 0x1c90be5c,
     0x15a6433d, 0x9dcd90b0, 0x84f39aca, 0x1b36925f,
     0x0988bec8, 0x0be55759, 0x06ab3306, 0x81a173ab,
     0x9e6125af, 0x61606463, 0x30897682, 0x006a08a5], by decide⟩

def afterC5 : Block :=
  ⟨#[0x348b9d36, 0x602dfca0, 0xb5b88fc3, 0x1c90be5c,
     0x15a6433d, 0x9dcd90b0, 0x84f39aca, 0x1b36925f,
     0x0988bec8, 0x0be55759, 0x06ab3306, 0x81a173ab,
     0x9e6125af, 0x61606463, 0x30897a82, 0x006a08a5], by decide⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_c5_stage25 :
    Cryptopals.MD4C5LowLoop55.correct25Checked beforeC5 =
      some beforeC5 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_c5_stage26 :
    Cryptopals.MD4C5LowLoop55.correct26Checked beforeC5 =
      some afterC5Bit26 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_c5_stage28 :
    Cryptopals.MD4C5LowTo28.correct28Checked afterC5Bit26 =
      some afterC5Bit26 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_c5_signed_tail :
    Cryptopals.MD4C5M8Loop55.runSignedM8Tail afterC5Bit26 =
      afterC5Bit26 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_c5_stage31 :
    Cryptopals.MD4C5M14Tail55.correct31Checked afterC5Bit26 =
      some afterC5 := by
  decide +kernel

theorem source_c5_stages_exact :
    Cryptopals.MD4C6ShieldSource55.c5Stages
      (Cryptopals.MD4C6ShieldSource55.beforeC5Source source) afterC5 := by
  rw [source_before_c5_exact]
  exact ⟨beforeC5, afterC5Bit26, afterC5Bit26,
    fixture_c5_stage25, fixture_c5_stage26, fixture_c5_stage28,
    by simpa only [fixture_c5_signed_tail] using fixture_c5_stage31⟩

def afterB5 : Block :=
  ⟨#[0x348b9d36, 0x602dfca0, 0xb5b88fc3, 0x1c90be5c,
     0x15a6433d, 0x9dcd90b0, 0x84f39aca, 0x1b36925f,
     0x0988bec8, 0x0be55759, 0x06ab3396, 0xa1a173ab,
     0x9e5ba5af, 0x61606463, 0x3084fa82, 0x006908a5], by decide⟩

def afterA6 : Block :=
  ⟨#[0x348b9d36, 0x6e2dfca0, 0xb5b88fc3, 0x1c90be5e,
     0x15a6433d, 0x9dcd90a9, 0x84f39aca, 0x1b36925f,
     0x0988bec8, 0x0be55759, 0x06ab3396, 0xa1a173ab,
     0x9e5ba5af, 0x61606463, 0x3084fa82, 0x006908a5], by decide⟩

def afterD6 : Block :=
  ⟨#[0x348b9d36, 0x6e2dfca0, 0xb5b88fc3, 0x1c90be5e,
     0x15a6433d, 0x9e4d90a9, 0x44f39aca, 0x1b36925f,
     0x0988bec8, 0xcbe55759, 0x06ab3396, 0xa1a173ab,
     0x9e5ba5af, 0x61606463, 0x3084fa82, 0x006908a5], by decide⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_b5_exact :
    Cryptopals.MD4B5Ordered55.runB5Checked afterC5 = some afterB5 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_a6_exact :
    Cryptopals.MD4A6Ordered55.runA6Checked afterB5 = some afterA6 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_d6_exact :
    Cryptopals.MD4D6Ordered55.correctD6Checked afterA6 = some afterD6 := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_c6_low_exact :
    Cryptopals.MD4C6Ordered55.runC6LowChecked afterD6 =
      some Cryptopals.MD4NaitoFallback55.prepared := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem fixture_c6_high_exact :
    Cryptopals.MD4C6HighOrdered55.correctHighChecked
      Cryptopals.MD4NaitoFallback55.prepared =
        some Cryptopals.MD4NaitoFallback55.prepared := by
  decide +kernel

/-- Concrete source-to-collision certificate for the one-bit paper-input
    variant. The host implementations test every named stage against these
    blocks; their runtime semantics remain outside the Lean theorem. -/
theorem source_reaches_checked_fallback :
    Cryptopals.MD4C6ShieldSource55.c5Stages
      (Cryptopals.MD4C6ShieldSource55.beforeC5Source source) afterC5 ∧
    Cryptopals.MD4B5Ordered55.runB5Checked afterC5 = some afterB5 ∧
    Cryptopals.MD4A6Ordered55.runA6Checked afterB5 = some afterA6 ∧
    Cryptopals.MD4D6Ordered55.correctD6Checked afterA6 = some afterD6 ∧
    Cryptopals.MD4C6Ordered55.runC6LowChecked afterD6 =
      some Cryptopals.MD4NaitoFallback55.prepared ∧
    Cryptopals.MD4C6HighOrdered55.correctHighChecked
      Cryptopals.MD4NaitoFallback55.prepared =
        some Cryptopals.MD4NaitoFallback55.prepared ∧
    Cryptopals.MD4NaitoSearch55.checkedSelection
      Cryptopals.MD4NaitoFallback55.prepared =
        some (7, Cryptopals.MD4NaitoFallback55.expected) ∧
    Cryptopals.MD4NaitoSearch55.acceptedPair
      Cryptopals.MD4NaitoFallback55.expected := by
  exact ⟨source_c5_stages_exact, fixture_b5_exact, fixture_a6_exact,
    fixture_d6_exact, fixture_c6_low_exact, fixture_c6_high_exact,
    Cryptopals.MD4NaitoFallback55.fallback_checked_selection,
    Cryptopals.MD4NaitoFallback55.expected_is_accepted_pair⟩

end Cryptopals.MD4NaitoSourceFixture55
