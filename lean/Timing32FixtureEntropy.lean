import SHA256

/-! The deterministic timing fixture's SHA-256 counter stream. The PRNG is
test infrastructure; these exact bytes provide a source-shaped bridge from
its two published seeds to the recorded Challenge 32 transcript. -/
namespace Cryptopals.NoisyTiming
open Cryptopals.FixedXor Cryptopals.SingleByteXor

def fixtureCounterBytes (counter : Nat) : List Byte :=
  (List.range 8).map fun index =>
    BitVec.ofNat 8 (counter / 256 ^ (7 - index) % 256)

theorem fixture_counter_bytes_length (counter : Nat) :
    (fixtureCounterBytes counter).length = 8 := by
  simp [fixtureCounterBytes]

theorem fixture_counter_zero : fixtureCounterBytes 0 = List.replicate 8 0 := by
  decide

theorem fixture_counter_one : fixtureCounterBytes 1 = List.replicate 7 0 ++ [1] := by
  decide

def fixtureHashInput (seed : List Byte) (counter : Nat) : List Byte :=
  ascii "Cryptopals fixture" ++ [0] ++ seed ++ fixtureCounterBytes counter

def fixtureHashBlock (seed : List Byte) (counter : Nat) : List Byte :=
  Cryptopals.SHA256.hashBytes (fixtureHashInput seed counter)

theorem fixture_hash_block_length (seed : List Byte) (counter : Nat) :
    (fixtureHashBlock seed counter).length = 32 :=
  Cryptopals.SHA256.hash_length _

/-- The buffer seen by both host implementations is a prefix of this
concatenation of consecutive, 32-byte SHA-256 counter blocks. -/
def fixtureStream (seed : List Byte) (blocks : Nat) : List Byte :=
  (List.range blocks).flatMap (fixtureHashBlock seed)

theorem fixture_stream_succ (seed : List Byte) (blocks : Nat) :
    fixtureStream seed (blocks + 1) =
      fixtureStream seed blocks ++ fixtureHashBlock seed blocks := by
  simp [fixtureStream, List.range_succ]

theorem fixture_stream_length (seed : List Byte) (blocks : Nat) :
    (fixtureStream seed blocks).length = 32 * blocks := by
  simp [fixtureStream, List.length_flatMap, fixture_hash_block_length,
    List.map_const', Nat.mul_comm]

def fixtureSegment (seed : List Byte) (start blocks : Nat) : List Byte :=
  (List.range blocks).flatMap fun index => fixtureHashBlock seed (start + index)

theorem fixture_segment_succ (seed : List Byte) (start blocks : Nat) :
    fixtureSegment seed start (blocks + 1) =
      fixtureSegment seed start blocks ++ fixtureHashBlock seed (start + blocks) := by
  simp [fixtureSegment, List.range_succ]

theorem fixture_segment_add (seed : List Byte) (start left right : Nat) :
    fixtureSegment seed start (left + right) =
      fixtureSegment seed start left ++ fixtureSegment seed (start + left) right := by
  simp [fixtureSegment, List.range_add, List.flatMap_append, List.flatMap_map,
    Nat.add_assoc]

theorem fixture_stream_add (seed : List Byte) (start blocks : Nat) :
    fixtureStream seed (start + blocks) =
      fixtureStream seed start ++ fixtureSegment seed start blocks := by
  simp [fixtureStream, fixtureSegment, List.range_add, List.flatMap_append,
    List.flatMap_map]

theorem fixture_segment_length (seed : List Byte) (start blocks : Nat) :
    (fixtureSegment seed start blocks).length = 32 * blocks := by
  simp [fixtureSegment, List.length_flatMap, fixture_hash_block_length,
    List.map_const', Nat.mul_comm]

def fixtureRead (stream : List Byte) (offset count : Nat) : List Byte :=
  (stream.drop offset).take count

theorem fixture_read_segment (seed : List Byte) (start blocks : Nat) :
    fixtureRead (fixtureStream seed (start + blocks)) (32 * start)
      (32 * blocks) = fixtureSegment seed start blocks := by
  rw [fixture_stream_add]
  simp [fixtureRead, fixture_stream_length]
  exact List.take_of_length_le (by simp [fixture_segment_length])

/-- Reading the buffered byte stream in two calls gives the same bytes as
one larger call, even when a call crosses a SHA-256 block boundary. -/
theorem fixture_read_chunking (stream : List Byte) (offset first second : Nat) :
    fixtureRead stream offset (first + second) =
      fixtureRead stream offset first ++
        fixtureRead stream (offset + first) second := by
  simp [fixtureRead, List.take_add, List.drop_drop]

theorem fixture_read_append_prefix (head tail : List Byte)
    (offset count : Nat) (h : offset + count ≤ head.length) :
    fixtureRead (head ++ tail) offset count =
      fixtureRead head offset count := by
  have hoffset : offset ≤ head.length := by omega
  unfold fixtureRead
  rw [List.drop_append_of_le_length hoffset]
  exact List.take_append_of_le_length (by simp; omega)

theorem fixture_read_nested (stream : List Byte) (offset inner total count : Nat)
    (h : inner + count ≤ total) :
    fixtureRead (fixtureRead stream offset total) inner count =
      fixtureRead stream (offset + inner) count := by
  simp [fixtureRead, List.drop_take, List.drop_drop, List.take_take]
  omega

/-- Every complete counter block is readable at its exact stream offset;
this is the boundary used by the chunked numeric certificates. -/
theorem fixture_read_last_block (seed : List Byte) (counter : Nat) :
    fixtureRead (fixtureStream seed (counter + 1)) (32 * counter) 32 =
      fixtureHashBlock seed counter := by
  rw [fixture_stream_succ]
  simp [fixtureRead, fixture_stream_length]
  exact List.take_of_length_le (by simp [fixture_hash_block_length])

theorem fixture_read_last_prefix (seed : List Byte) (counter count : Nat)
    (hcount : count ≤ 32) :
    fixtureRead (fixtureStream seed (counter + 1)) (32 * counter) count =
      (fixtureHashBlock seed counter).take count := by
  have h := congrArg (fun bytes => bytes.take count)
    (fixture_read_last_block seed counter)
  simpa [fixtureRead, List.take_take, Nat.min_eq_left hcount] using h

theorem fixture_read_block (seed : List Byte) (counter blocks : Nat)
    (h : counter < blocks) :
    fixtureRead (fixtureStream seed blocks) (32 * counter) 32 =
      fixtureHashBlock seed counter := by
  induction blocks with
  | zero => omega
  | succ previous ih =>
      by_cases hprior : counter < previous
      · rw [fixture_stream_succ]
        rw [fixture_read_append_prefix (h := by
          rw [fixture_stream_length]
          omega)]
        exact ih hprior
      · have heq : counter = previous := by omega
        subst counter
        exact fixture_read_last_block seed previous

theorem fixture_read_word (seed : List Byte) (counter blocks word : Nat)
    (hcounter : counter < blocks) (hword : word < 8) :
    fixtureRead (fixtureStream seed blocks) (32 * counter + 4 * word) 4 =
      fixtureRead (fixtureHashBlock seed counter) (4 * word) 4 := by
  rw [← fixture_read_nested (fixtureStream seed blocks) (32 * counter)
    (4 * word) 32 4 (by omega)]
  rw [fixture_read_block seed counter blocks hcounter]

/-- Every four-byte sampler draw is in counter block `draw / 8` at word
`draw % 8`. This connects a numeric chunk certificate to the source's
sequential `below` calls without assuming block-aligned reads by hand. -/
theorem fixture_read_draw (seed : List Byte) (blocks draw : Nat)
    (h : draw < 8 * blocks) :
    fixtureRead (fixtureStream seed blocks) (4 * draw) 4 =
      fixtureRead (fixtureHashBlock seed (draw / 8)) (4 * (draw % 8)) 4 := by
  have hcounter : draw / 8 < blocks := by omega
  have hword : draw % 8 < 8 := Nat.mod_lt _ (by decide)
  have offset : 4 * draw = 32 * (draw / 8) + 4 * (draw % 8) := by omega
  rw [offset]
  exact fixture_read_word seed (draw / 8) blocks (draw % 8) hcounter hword

/-- The host sampler reads four bytes in network order, then rejects the
incomplete final interval before reducing modulo the requested bound. -/
def fixtureWord32 (bytes : List Byte) : Nat :=
  bytes.foldl (fun word byte => 256 * word + byte.toNat) 0

theorem fixture_word32_four_lt (a b c d : Byte) :
    fixtureWord32 [a, b, c, d] < 2 ^ 32 := by
  have ha : a.toNat < 256 := a.isLt
  have hb : b.toNat < 256 := b.isLt
  have hc : c.toNat < 256 := c.isLt
  have hd : d.toNat < 256 := d.isLt
  simp only [fixtureWord32, List.foldl_cons, List.foldl_nil]
  omega

def fixtureBelow (stream : List Byte) (offset bound tries : Nat) :
    Option (Nat × Nat) :=
  match tries with
  | 0 => none
  | tries + 1 =>
      let word := fixtureWord32 (fixtureRead stream offset 4)
      if word < 2 ^ 32 - 2 ^ 32 % bound then
        some (word % bound, offset + 4)
      else
        fixtureBelow stream (offset + 4) bound tries

theorem fixture_below_first (stream : List Byte) (offset bound tries : Nat)
    (h : fixtureWord32 (fixtureRead stream offset 4) <
      2 ^ 32 - 2 ^ 32 % bound) :
    fixtureBelow stream offset bound (tries + 1) =
      some (fixtureWord32 (fixtureRead stream offset 4) % bound, offset + 4) := by
  simp [fixtureBelow, h]

theorem fixture_below_second (stream : List Byte) (offset bound tries : Nat)
    (reject : ¬ fixtureWord32 (fixtureRead stream offset 4) <
      2 ^ 32 - 2 ^ 32 % bound)
    (accept : fixtureWord32 (fixtureRead stream (offset + 4) 4) <
      2 ^ 32 - 2 ^ 32 % bound) :
    fixtureBelow stream offset bound (tries + 2) =
      some (fixtureWord32 (fixtureRead stream (offset + 4) 4) % bound,
        offset + 8) := by
  simp [fixtureBelow, reject, accept, Nat.add_assoc]

theorem fixture_below_result_lt (stream : List Byte) (offset bound tries value next : Nat)
    (hbound : 0 < bound)
    (h : fixtureBelow stream offset bound tries = some (value, next)) :
    value < bound := by
  induction tries generalizing offset with
  | zero => simp [fixtureBelow] at h
  | succ remaining ih =>
      simp only [fixtureBelow] at h
      split at h
      · cases h
        exact Nat.mod_lt _ hbound
      · exact ih (offset + 4) h

/-- A source-shaped Fisher–Yates shuffle reads one 32-bit word for each
descending index. A fixed `base` lets a certificate cover any shuffle in the
counter stream without rebuilding its preceding prefix. -/
def timingShuffleWord (stream : List Byte) (base draw : Nat) : Nat :=
  fixtureWord32 (fixtureRead stream (base + 4 * draw) 4)

theorem timing_shuffle_word_segment (seed : List Byte)
    (start blocks base draw : Nat)
    (h : base + 4 * draw + 4 ≤ 32 * blocks) :
    timingShuffleWord (fixtureStream seed (start + blocks))
      (32 * start + base) draw =
      timingShuffleWord (fixtureSegment seed start blocks) base draw := by
  unfold timingShuffleWord
  rw [← fixture_read_segment seed start blocks]
  rw [fixture_read_nested _ _ _ _ _ h]
  congr 1
  congr 1
  omega

theorem timing_shuffle_word_stream_extension (seed : List Byte)
    (short extra base draw : Nat)
    (h : base + 4 * draw + 4 ≤ 32 * short) :
    timingShuffleWord (fixtureStream seed (short + extra)) base draw =
      timingShuffleWord (fixtureStream seed short) base draw := by
  unfold timingShuffleWord
  rw [fixture_stream_add]
  rw [fixture_read_append_prefix (h := by
    rw [fixture_stream_length]
    omega)]

def timingShuffleChunk (stream : List Byte) (base start count : Nat) : List Nat :=
  (List.range count).map fun step => timingShuffleWord stream base (start + step)

def timingShuffleAccepts (draws : List Nat) : Bool :=
  (List.range 255).all fun draw =>
    draws[draw]! < 2 ^ 32 - 2 ^ 32 % (256 - draw)

/-- A certified accepted shuffle word follows the host rejection sampler's
first-accept branch and consumes exactly four bytes. -/
theorem timing_shuffle_below_at (stream : List Byte) (base draw tries : Nat)
    (draws : List Nat) (hd : draw < 255)
    (ha : timingShuffleAccepts draws = true)
    (hw : draws[draw]! = timingShuffleWord stream base draw) :
    fixtureBelow stream (base + 4 * draw) (256 - draw) (tries + 1) =
      some (draws[draw]! % (256 - draw), base + 4 * (draw + 1)) := by
  have h := (List.all_eq_true.mp ha) draw (List.mem_range.mpr hd)
  have haccept : timingShuffleWord stream base draw <
      2 ^ 32 - 2 ^ 32 % (256 - draw) := by
    have hp : draws[draw]! < 2 ^ 32 - 2 ^ 32 % (256 - draw) := by
      simpa [timingShuffleAccepts] using h
    simpa [hw] using hp
  have hfirst := fixture_below_first stream (base + 4 * draw)
    (256 - draw) tries haccept
  rw [hw]
  simpa [timingShuffleWord, Nat.mul_add, Nat.add_assoc] using hfirst

/-- The finite sampler schedule stops at the first failed `below` call;
its output is the byte offset after all requested shuffle draws. -/
def timingShuffleOffsetRun (stream : List Byte) (offset draw remaining : Nat) :
    Option Nat :=
  match remaining with
  | 0 => some offset
  | remaining + 1 =>
      match fixtureBelow stream offset (256 - draw) 256 with
      | none => none
      | some (_, next) =>
          timingShuffleOffsetRun stream next (draw + 1) remaining

theorem timing_shuffle_offset_run_correct (stream : List Byte) (base : Nat)
    (draws : List Nat) (ha : timingShuffleAccepts draws = true)
    (hw : ∀ draw < 255, draws[draw]! = timingShuffleWord stream base draw)
    (start remaining : Nat) (hsum : start + remaining = 255) :
    timingShuffleOffsetRun stream (base + 4 * start) start remaining =
      some (base + 4 * 255) := by
  induction remaining generalizing start with
  | zero =>
      have hstart : start = 255 := by omega
      subst start
      rfl
  | succ rest ih =>
      have hd : start < 255 := by omega
      have hnext : start + 1 + rest = 255 := by omega
      have hfirst := timing_shuffle_below_at stream base start 255 draws hd
        ha (hw start hd)
      have htail := ih (start + 1) hnext
      simp only [timingShuffleOffsetRun]
      rw [hfirst]
      simpa [Nat.mul_add, Nat.add_assoc] using htail

theorem timing_shuffle_full_run (stream : List Byte) (base : Nat)
    (draws : List Nat) (ha : timingShuffleAccepts draws = true)
    (hw : ∀ draw < 255, draws[draw]! = timingShuffleWord stream base draw) :
    timingShuffleOffsetRun stream base 0 255 = some (base + 1020) := by
  simpa using timing_shuffle_offset_run_correct stream base draws ha hw 0 255
    (by decide)

theorem timing_shuffle_full_run_segment (seed : List Byte)
    (start blocks base : Nat) (draws : List Nat)
    (hfit : base + 1020 ≤ 32 * blocks)
    (ha : timingShuffleAccepts draws = true)
    (hw : ∀ draw < 255,
      draws[draw]! = timingShuffleWord (fixtureSegment seed start blocks) base draw) :
    timingShuffleOffsetRun (fixtureStream seed (start + blocks))
      (32 * start + base) 0 255 =
      some (32 * start + base + 1020) := by
  apply timing_shuffle_full_run _ _ draws ha
  intro draw hd
  rw [hw draw hd]
  exact (timing_shuffle_word_segment seed start blocks base draw (by omega)).symm

def timingShuffleStep (state : Array Nat × Nat) (word : Nat) : Array Nat × Nat :=
  let (order, draw) := state
  let index := 255 - draw
  let other := word % (index + 1)
  let left := order[index]!
  let right := order[other]!
  ((order.set! index right).set! other left, draw + 1)

def timingShuffleAdvance (state : Array Nat × Nat) (draws : List Nat) :
    Array Nat × Nat :=
  draws.foldl timingShuffleStep state

theorem timing_shuffle_advance_append (state : Array Nat × Nat)
    (left right : List Nat) :
    timingShuffleAdvance state (left ++ right) =
      timingShuffleAdvance (timingShuffleAdvance state left) right := by
  simp [timingShuffleAdvance, List.foldl_append]

theorem timing_shuffle_advance_flatten (state : Array Nat × Nat)
    (chunks : List (List Nat)) :
    timingShuffleAdvance state chunks.flatten =
      chunks.foldl timingShuffleAdvance state := by
  induction chunks generalizing state with
  | nil => simp [timingShuffleAdvance]
  | cons head tail ih =>
      simp only [List.flatten_cons, List.foldl_cons]
      rw [timing_shuffle_advance_append, ih]

def timingShuffleOrder (draws : List Nat) : Array Nat :=
  (timingShuffleAdvance ((List.range 256).toArray, 0) draws).1

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem timing_noise_counter_zero :
    fixtureHashBlock (ascii "Timing noise") 0 =
      [0x0d, 0xf1, 0xc2, 0xf8, 0xdf, 0x18, 0xde, 0xb6,
       0xb9, 0x24, 0xf6, 0x00, 0xb9, 0x8e, 0x10, 0x6c,
       0xf9, 0x78, 0x83, 0x4a, 0xbb, 0xb5, 0xcf, 0x43,
       0xcb, 0x68, 0x23, 0x9d, 0xc5, 0xc9, 0x93, 0x0e] := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem timing_attacker_counter_zero :
    fixtureHashBlock (ascii "Timing attacker") 0 =
      [0xd3, 0xe6, 0x56, 0xaa, 0xf4, 0xbc, 0xa9, 0xf0,
       0xa3, 0xd8, 0x14, 0xbc, 0x97, 0x3c, 0x5b, 0x84,
       0x94, 0xfc, 0x03, 0x5e, 0xfd, 0x4a, 0x5c, 0xf6,
       0x1b, 0x96, 0x9a, 0x5d, 0x03, 0xe4, 0xab, 0xea] := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem timing_noise_counter_one :
    fixtureHashBlock (ascii "Timing noise") 1 =
      [0x59, 0xfd, 0x16, 0x02, 0x17, 0xaa, 0x35, 0xff,
       0xb6, 0xab, 0xff, 0xbb, 0x33, 0xba, 0x95, 0xa4,
       0x1e, 0x7a, 0x8e, 0x2c, 0xcc, 0x69, 0xc7, 0x44,
       0x1a, 0x0b, 0xb9, 0x76, 0xc2, 0xff, 0x05, 0x16] := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem timing_attacker_counter_one :
    fixtureHashBlock (ascii "Timing attacker") 1 =
      [0x2c, 0xe1, 0x1d, 0x5a, 0x27, 0xd7, 0xfb, 0x13,
       0xd6, 0xb3, 0x5b, 0xf2, 0x56, 0x17, 0x6a, 0xdc,
       0x79, 0x96, 0x9a, 0x83, 0x57, 0x1d, 0x92, 0x33,
       0x78, 0xb4, 0x3c, 0x7e, 0xae, 0x49, 0x8f, 0xd1] := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem timing_noise_final_block :
    fixtureHashBlock (ascii "Timing noise") 158093 =
      [0x9c, 0x2d, 0x55, 0x48, 0x8a, 0xe5, 0x23, 0x3f,
       0x4a, 0x70, 0x9c, 0x8a, 0x49, 0x20, 0x8a, 0x96,
       0x31, 0x98, 0xb0, 0x4c, 0x89, 0xeb, 0xf6, 0xb9,
       0x66, 0x88, 0xe3, 0x73, 0xe9, 0x38, 0xc4, 0x0a] := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem timing_attacker_final_block :
    fixtureHashBlock (ascii "Timing attacker") 39397 =
      [0xb2, 0x3c, 0x19, 0x2a, 0x0f, 0xca, 0x79, 0xd1,
       0x88, 0x2c, 0x51, 0x9a, 0x0e, 0x77, 0x99, 0x68,
       0x94, 0xd6, 0x01, 0x68, 0x36, 0x2e, 0x4d, 0x28,
       0x56, 0xc0, 0x11, 0x0b, 0xb7, 0x3b, 0xc3, 0xd7] := by
  decide +kernel

theorem timing_noise_final_read :
    fixtureRead (fixtureStream (ascii "Timing noise") 158094) (32 * 158093) 8 =
      [0x9c, 0x2d, 0x55, 0x48, 0x8a, 0xe5, 0x23, 0x3f] := by
  rw [fixture_read_last_prefix _ _ _ (by decide), timing_noise_final_block]
  decide

theorem timing_attacker_final_read :
    fixtureRead (fixtureStream (ascii "Timing attacker") 39398) (32 * 39397) 16 =
      [0xb2, 0x3c, 0x19, 0x2a, 0x0f, 0xca, 0x79, 0xd1,
       0x88, 0x2c, 0x51, 0x9a, 0x0e, 0x77, 0x99, 0x68] := by
  rw [fixture_read_last_prefix _ _ _ (by decide), timing_attacker_final_block]
  decide

end Cryptopals.NoisyTiming
