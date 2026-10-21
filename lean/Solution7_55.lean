import Solution4_30
import Reliability

/-! Wang's MD4 differential, Naito's corrections, exact paper vectors and retry bounds. -/
namespace Cryptopals.MD4Collision
open Cryptopals.FixedXor Cryptopals.Reliability
abbrev Word := BitVec 32

def fBit (selector left right : Bool) : Bool :=
  (selector && left) || (!selector && right)

/-- MD4 F(d4,a4,b3) is independent of b3 exactly when d4 is set. -/
theorem f_independent_of_third_iff (selector : Bool) :
    (∀ left right₀ right₁, fBit selector left right₀ = fBit selector left right₁) ↔
      selector = true := by
  cases selector <;> decide

theorem naito_table7_corrected_bit (a4 b3 b3' : Bool) :
    fBit true a4 b3 = fBit true a4 b3' := by
  cases a4 <;> cases b3 <;> cases b3' <;> decide

theorem naito_table7_printed_zero_fails :
    fBit false false false ≠ fBit false false true := by decide

/-- Wang Table 2's d3/m9 step is a round-one d-step, whose rotation is 7. -/
theorem wang_table2_step10_shift : Cryptopals.MD4.shift 0 9 = 7 := by decide

theorem wang_probability_numerator : 1 * 1 * 1 * 7 * 3 = 21 := by decide
theorem wang_probability_denominator : 4 * 4 * 2 * 8 * 4 = 1024 := by decide
theorem wang_probability_cross_product :
    1 * 1 * 1 * 7 * 3 * 1024 = 21 * (4 * 4 * 2 * 8 * 4) := by decide
theorem corrected_conditions_probability_denominator : 2^2 = 4 := by decide

theorem wang_retry_budget_128 : MeetsFailureBound 1003 1024 4282 128 :=
  wang_4282_meets

theorem corrected_retry_budget_128 : MeetsFailureBound 3 4 309 128 :=
  corrected_309_meets

/-- Conditional on independent 1/4 successes, Naito's 2^19 search has failure below 2^-128. -/
theorem naito_inner_search_bound : MeetsFailureBound 3 4 (2^19) 128 := by
  have extended := failure_bound_monotone 3 4 309 (2^19 - 309) 128 (by decide) corrected_309_meets
  simpa using extended

def wordBytes (word : Word) : List Byte :=
  (List.range 4).map fun index => BitVec.ofNat 8 (word.toNat >>> (8 * index))

def message (words : List Word) : List Byte := words.flatMap wordBytes

def wangLeft : List Word :=
  [0x4d7a9c83,0x56cb927a,0xb9d5a578,0x57a7a5ee,
   0xde748a3c,0xdcc366b3,0xb683a020,0x3b2a5d9f,
   0xc69d71b3,0xf9e99198,0xd79f805e,0xa63bb2e8,
   0x45dd8e31,0x97e31fe5,0x2794bf08,0xb9e8c3e9]

def wangRight : List Word :=
  [0x4d7a9c83,0xd6cb927a,0x29d5a578,0x57a7a5ee,
   0xde748a3c,0xdcc366b3,0xb683a020,0x3b2a5d9f,
   0xc69d71b3,0xf9e99198,0xd79f805e,0xa63bb2e8,
   0x45dc8e31,0x97e31fe5,0x2794bf08,0xb9e8c3e9]

def naitoLeft : List Word :=
  [0x368b9d37,0x7e2dfc60,0xb5b88fcb,0x0c8fbe56,
   0x01a6662d,0x9ecc3929,0xaa35aabf,0x887f929f,
   0x2740a2c8,0xc8c12039,0xbbb401bd,0xc1983331,
   0xe45e1f61,0xc150d565,0xee27d04a,0xf1dfec4c]

def naitoRight : List Word :=
  [0x368b9d37,0xfe2dfc60,0x25b88fcb,0x0c8fbe56,
   0x01a6662d,0x9ecc3929,0xaa35aabf,0x887f929f,
   0x2740a2c8,0xc8c12039,0xbbb401bd,0xc1983331,
   0xe45d1f61,0xc150d565,0xee27d04a,0xf1dfec4c]

/-- The exact three-word message differential required by Challenge 55. -/
def applyWangDifferential (words : List Word) : List Word :=
  ((words.modify 1 fun word => word + 0x80000000).modify 2 fun word =>
    word + 0x70000000).modify 12 fun word => word - 0x00010000

theorem wang_right_is_challenge_differential :
    applyWangDifferential wangLeft = wangRight := by decide

theorem naito_right_is_challenge_differential :
    applyWangDifferential naitoLeft = naitoRight := by decide

theorem wang_messages_are_distinct : message wangLeft ≠ message wangRight := by
  decide

theorem naito_messages_are_distinct : message naitoLeft ≠ message naitoRight := by
  decide

def wangDigest : Cryptopals.MD4.State :=
  ⟨#[0x1d6a7e4d,0x2d3da9ef,0x5db405de,0x9b424c86], by rfl⟩
def naitoDigest : Cryptopals.MD4.State :=
  ⟨#[0xf044fbde,0xb45dd5bf,0x4e07cd07,0x3a630db1], by rfl⟩
def wangCompressionState : Cryptopals.MD4.State :=
  ⟨#[0x5f5c1a0d,0x71b36046,0x1b5435da,0x9b0d807a], by rfl⟩
def naitoCompressionState : Cryptopals.MD4.State :=
  ⟨#[0x23082a62,0x358603c7,0x76b33ed2,0x95e220d9], by rfl⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem wang_paper_compression_state :
    Cryptopals.MerkleDamgard.process Cryptopals.MD4.compress Cryptopals.MD4.initial
      (Cryptopals.MerkleDamgard.blocks (message wangLeft)) = wangCompressionState ∧
    Cryptopals.MerkleDamgard.process Cryptopals.MD4.compress Cryptopals.MD4.initial
      (Cryptopals.MerkleDamgard.blocks (message wangRight)) = wangCompressionState := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem naito_paper_compression_state :
    Cryptopals.MerkleDamgard.process Cryptopals.MD4.compress Cryptopals.MD4.initial
      (Cryptopals.MerkleDamgard.blocks (message naitoLeft)) = naitoCompressionState ∧
    Cryptopals.MerkleDamgard.process Cryptopals.MD4.compress Cryptopals.MD4.initial
      (Cryptopals.MerkleDamgard.blocks (message naitoRight)) = naitoCompressionState := by
  decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem wang_paper_collision :
    Cryptopals.MD4.digest (message wangLeft) = wangDigest ∧
    Cryptopals.MD4.digest (message wangRight) = wangDigest := by decide +kernel

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem naito_paper_collision :
    Cryptopals.MD4.digest (message naitoLeft) = naitoDigest ∧
    Cryptopals.MD4.digest (message naitoRight) = naitoDigest := by decide +kernel

def run : IO Unit := IO.println "MD4 collision: Wang and Naito vectors, errata and 2^-128 budgets proved"
end Cryptopals.MD4Collision
