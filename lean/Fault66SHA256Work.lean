import SHA256
import Fault66FullWidthSourceEncoding
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false

/-! A counted companion for the existing manual SHA-256 model. The charge
is in specified bit positions, not measured host time. A word operation is
charged `(2*32+1)^2`; each schedule extension receives 20 such operations,
each compression round 32, and each feed-forward 8. These envelopes cover
the additions, rotations, shifts, Boolean operations, indexing and control
in the corresponding definitions. The separate framing allowance covers
at most 67 input bytes and 72 padding/length bytes. -/
namespace Cryptopals.Fault66SHA256Work

open Cryptopals.MerkleDamgard
open Cryptopals.SHA256
open Cryptopals.Fault66FullWidthSourceEncoding

def wordPrice : Nat := (2 * 32 + 1) ^ 2
def readPrice : Nat := 16 * 4 * wordPrice
def schedulePrice : Nat := 20 * wordPrice + 200
def roundPrice : Nat := 32 * wordPrice + 200
def feedPrice : Nat := 8 * wordPrice + 200
def framingPrice : Nat := (67 + 72) * wordPrice + 1000

def scheduleStep (acc : List Word × Nat) (_index : Nat) : List Word × Nat :=
  (expand acc.1, acc.2 + schedulePrice)

def countedSchedule (block : Block) : List Word × Nat :=
  (List.range 48).foldl scheduleStep ((words true block).toList, readPrice)

theorem schedule_fold_value (indices : List Nat) (values : List Word)
    (spent : Nat) :
    (indices.foldl scheduleStep (values, spent)).1 =
      indices.foldl (fun current _ => expand current) values := by
  induction indices generalizing values spent with
  | nil => rfl
  | cons index rest ih =>
      simpa only [List.foldl_cons, scheduleStep] using
        ih (expand values) (spent + schedulePrice)

theorem schedule_fold_cost (indices : List Nat) (values : List Word)
    (spent : Nat) :
    (indices.foldl scheduleStep (values, spent)).2 =
      spent + indices.length * schedulePrice := by
  induction indices generalizing values spent with
  | nil => simp
  | cons index rest ih =>
      have tail := ih (expand values) (spent + schedulePrice)
      simp only [List.foldl_cons, scheduleStep, List.length_cons,
        Nat.succ_mul] at *
      omega

theorem counted_schedule_value (block : Block) :
    (countedSchedule block).1 = schedule block := by
  exact schedule_fold_value (List.range 48) (words true block).toList readPrice

theorem counted_schedule_cost (block : Block) :
    (countedSchedule block).2 = readPrice + 48 * schedulePrice := by
  simpa only [countedSchedule, List.length_range] using
    schedule_fold_cost (List.range 48) (words true block).toList readPrice

theorem schedule_length (block : Block) : (schedule block).length = 64 := by
  have generic (indices : List Nat) (values : List Word) :
      (indices.foldl (fun current _ => expand current) values).length =
        values.length + indices.length := by
    induction indices generalizing values with
    | nil => simp
    | cons index rest ih =>
        have tail := ih (expand values)
        simp only [List.foldl_cons, List.length_cons] at *
        rw [expansion_length] at tail
        omega
  have h := generic (List.range 48) (words true block).toList
  have baseLen : (words true block).toList.length = 16 := by simp
  rw [baseLen] at h
  norm_num at h
  change ((List.range 48).foldl
    (fun values _ => expand values) (words true block).toList).length = 64
  exact h

def roundStep (acc : State × Nat) (entry : Nat × Word) : State × Nat :=
  (round acc.1 entry.1 entry.2, acc.2 + roundPrice)

theorem round_fold_value (entries : List (Nat × Word))
    (state : State) (spent : Nat) :
    (entries.foldl roundStep (state, spent)).1 =
      entries.foldl (fun current entry => round current entry.1 entry.2) state := by
  induction entries generalizing state spent with
  | nil => rfl
  | cons entry rest ih =>
      simpa only [List.foldl_cons, roundStep] using
        ih (round state entry.1 entry.2) (spent + roundPrice)

theorem round_fold_cost (entries : List (Nat × Word))
    (state : State) (spent : Nat) :
    (entries.foldl roundStep (state, spent)).2 =
      spent + entries.length * roundPrice := by
  induction entries generalizing state spent with
  | nil => simp
  | cons entry rest ih =>
      have tail := ih (round state entry.1 entry.2) (spent + roundPrice)
      simp only [List.foldl_cons, roundStep, List.length_cons,
        Nat.succ_mul] at *
      omega

def countedCompress (state : State) (block : Block) : State × Nat :=
  let wordList := countedSchedule block
  let rounds := ((List.range 64).zip wordList.1).foldl roundStep (state, 0)
  (state.zipWith (· + ·) rounds.1, wordList.2 + rounds.2 + feedPrice)

theorem counted_compress_value (state : State) (block : Block) :
    (countedCompress state block).1 = compress state block := by
  simp only [countedCompress, compress, counted_schedule_value,
    round_fold_value]

def compressPrice : Nat :=
  readPrice + 48 * schedulePrice + 64 * roundPrice + feedPrice

theorem counted_compress_cost (state : State) (block : Block) :
    (countedCompress state block).2 = compressPrice := by
  have scheduleCost := counted_schedule_cost block
  have scheduleValue := counted_schedule_value block
  have roundsCost := round_fold_cost
    ((List.range 64).zip (countedSchedule block).1) state 0
  have entries : ((List.range 64).zip (countedSchedule block).1).length = 64 := by
    rw [scheduleValue]
    simp [schedule_length]
  simp only [countedCompress, compressPrice]
  rw [scheduleCost, roundsCost, entries]
  omega

def processStep (acc : State × Nat) (block : Block) : State × Nat :=
  let next := countedCompress acc.1 block
  (next.1, acc.2 + next.2)

def countedDigest (message : List Cryptopals.FixedXor.Byte) : State × Nat :=
  (paddedBlocks true message).foldl processStep (initial, 0)

theorem process_fold_value (blocks : List Block) (state : State)
    (spent : Nat) :
    (blocks.foldl processStep (state, spent)).1 =
      blocks.foldl compress state := by
  induction blocks generalizing state spent with
  | nil => rfl
  | cons block rest ih =>
      change (rest.foldl processStep
        ((countedCompress state block).1,
          spent + (countedCompress state block).2)).1 =
        rest.foldl compress (compress state block)
      rw [counted_compress_value]
      exact ih (compress state block)
        (spent + (countedCompress state block).2)

theorem process_fold_cost (blocks : List Block) (state : State)
    (spent : Nat) :
    (blocks.foldl processStep (state, spent)).2 =
      spent + blocks.length * compressPrice := by
  induction blocks generalizing state spent with
  | nil => simp
  | cons block rest ih =>
      have tail := ih (countedCompress state block).1
        (spent + (countedCompress state block).2)
      have one := counted_compress_cost state block
      change (rest.foldl processStep
        ((countedCompress state block).1,
          spent + (countedCompress state block).2)).2 =
        spent + (rest.length + 1) * compressPrice
      rw [one] at tail ⊢
      simp only [Nat.add_mul, Nat.one_mul]
      omega

theorem counted_digest_value (message : List Cryptopals.FixedXor.Byte) :
    (countedDigest message).1 = digest message := by
  simpa only [countedDigest, digest, process] using
    process_fold_value (paddedBlocks true message) initial 0

theorem counted_digest_cost (message : List Cryptopals.FixedXor.Byte) :
    (countedDigest message).2 =
      (paddedBlocks true message).length * compressPrice := by
  simpa only [countedDigest, zero_add] using
    process_fold_cost (paddedBlocks true message) initial 0

def twoBlockHashPrice : Nat := 2 * compressPrice + framingPrice

theorem two_block_hash_price_exact : twoBlockHashPrice = 26659475 := by
  decide

theorem full_width_scan_hash_bit_work
    (prefixes : List Nat)
    (valid : ∀ known ∈ prefixes, 1 ≤ known ∧ known + 2 ≤ 125)
    (candidates : prefixes.length ≤ 2 ^ 26 - 2) :
    Cryptopals.Fault66FullWidthSourceCallBudget.scanHashes 125 prefixes *
      twoBlockHashPrice ≤ 887387166268655200 := by
  have calls := (Cryptopals.Fault66FullWidthSourceCallBudget.full_width_scan_calls
    prefixes valid candidates).1
  have scaled := Nat.mul_le_mul_right twoBlockHashPrice calls
  rw [two_block_hash_price_exact] at scaled ⊢
  simpa only using scaled

theorem encoded_pair_price (left right :
    (Cryptopals.ConcreteCurve.curve 11279326).Point) :
    (countedDigest
      (Cryptopals.ConcreteFault66CurveProbe.encodeCurvePair left right)).2 +
      framingPrice ≤ twoBlockHashPrice := by
  rw [counted_digest_cost]
  have blocks := encoded_curve_pair_sha256_blocks_at_most_two left right
  exact Nat.add_le_add_right
    (Nat.mul_le_mul_right compressPrice blocks) framingPrice

end Cryptopals.Fault66SHA256Work
