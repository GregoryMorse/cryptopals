import ConcreteRSA61SHA1

set_option autoImplicit false
set_option Elab.async false

/-! A counted companion for the existing SHA-1 model. One fixed 38-byte
message pads to one block. The price charges 32-bit word operations in the
source's 16 initial word reads, 64 schedule extensions, 80 compression
rounds, five feed-forward additions and byte framing. It is a specified
bit-position model, not measured host time. -/
namespace Cryptopals.ConcreteRSA61SHA1Work

open Cryptopals.MerkleDamgard
open Cryptopals.SHA1
open Cryptopals.ConcreteRSA61SHA1

def wordPrice : Nat := (2 * 32 + 1) ^ 2
def readPrice : Nat := 16 * 4 * wordPrice
def schedulePrice : Nat := 5 * wordPrice + 100
def roundPrice : Nat := 20 * wordPrice + 100
def feedPrice : Nat := 5 * wordPrice + 100
def framingPrice : Nat := (26 + 20) * wordPrice + 1000

def scheduleStep (acc : List Word × Nat) (_index : Nat) : List Word × Nat :=
  (expand acc.1, acc.2 + schedulePrice)

def countedSchedule (block : Block) : List Word × Nat :=
  (List.range 64).foldl scheduleStep ((words true block).toList, readPrice)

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
  exact schedule_fold_value (List.range 64) (words true block).toList readPrice

theorem counted_schedule_cost (block : Block) :
    (countedSchedule block).2 = readPrice + 64 * schedulePrice := by
  simpa only [countedSchedule, List.length_range] using
    schedule_fold_cost (List.range 64) (words true block).toList readPrice

theorem schedule_length (block : Block) : (schedule block).length = 80 := by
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
  have h := generic (List.range 64) (words true block).toList
  have baseLen : (words true block).toList.length = 16 := by simp
  rw [baseLen] at h
  norm_num at h
  change ((List.range 64).foldl
    (fun values _ => expand values) (words true block).toList).length = 80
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
  let rounds := ((List.range 80).zip wordList.1).foldl roundStep (state, 0)
  (state.zipWith (· + ·) rounds.1, wordList.2 + rounds.2 + feedPrice)

theorem counted_compress_value (state : State) (block : Block) :
    (countedCompress state block).1 = compress state block := by
  simp only [countedCompress, compress, counted_schedule_value,
    round_fold_value]

theorem counted_compress_cost (state : State) (block : Block) :
    (countedCompress state block).2 =
      readPrice + 64 * schedulePrice + 80 * roundPrice + feedPrice := by
  have scheduleCost := counted_schedule_cost block
  have scheduleValue := counted_schedule_value block
  have roundsCost := round_fold_cost
    ((List.range 80).zip (countedSchedule block).1) state 0
  have entries : ((List.range 80).zip (countedSchedule block).1).length = 80 := by
    rw [scheduleValue]
    simp [schedule_length]
  simp only [countedCompress]
  rw [scheduleCost, roundsCost, entries]
  omega

def compressPrice : Nat :=
  readPrice + 64 * schedulePrice + 80 * roundPrice + feedPrice

def processStep (acc : State × Nat) (block : Block) : State × Nat :=
  let next := countedCompress acc.1 block
  (next.1, acc.2 + next.2)

def countedProcess (state : State) (blocks : List Block) : State × Nat :=
  blocks.foldl processStep (state, 0)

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
      have one : (countedCompress state block).2 = compressPrice := by
        simpa only [compressPrice] using counted_compress_cost state block
      change (rest.foldl processStep
        ((countedCompress state block).1,
          spent + (countedCompress state block).2)).2 =
        spent + (rest.length + 1) * compressPrice
      rw [one] at tail ⊢
      simp only [Nat.add_mul, Nat.one_mul]
      omega

def countedDigest (message : List Cryptopals.FixedXor.Byte) : State × Nat :=
  countedProcess initial (paddedBlocks true message)

theorem counted_digest_value (message : List Cryptopals.FixedXor.Byte) :
    (countedDigest message).1 = digest message := by
  simpa only [countedDigest, countedProcess, digest, process] using
    process_fold_value (paddedBlocks true message) initial 0

def manualDigestPrice : Nat :=
  readPrice + 64 * schedulePrice + 80 * roundPrice +
    feedPrice + framingPrice

theorem counted_fixed_digest_cost :
    (countedDigest messageBytes).2 + framingPrice = manualDigestPrice := by
  have oneBlock := ConcreteRSA61SHA1.one_block.2
  have work := process_fold_cost
    (paddedBlocks true messageBytes) initial 0
  change (countedDigest messageBytes).2 =
    0 + (paddedBlocks true messageBytes).length * compressPrice at work
  rw [oneBlock] at work
  simp only [zero_add, one_mul] at work
  rw [work]
  rfl

theorem counted_fixed_hash_integer :
    digestInteger (countedDigest messageBytes).1 =
      ConcreteDuplicateRSA61Inputs.message := by
  rw [counted_digest_value]
  exact ConcreteRSA61SHA1.fixed_hash_integer

theorem manual_digest_price_le : manualDigestPrice ≤ 10000000 := by
  decide

theorem two_manual_digest_price_le :
    2 * manualDigestPrice ≤ 20000000 := by
  have one := manual_digest_price_le
  omega

end Cryptopals.ConcreteRSA61SHA1Work
