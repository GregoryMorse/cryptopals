import LimbArrayLoops

set_option autoImplicit false

/-! The source's shift/mask split, indexed shift/sum join, and four-word
array walk are the same little-endian representation used by the proved
word chains. Array order and all final flags are explicit. -/
namespace Cryptopals.LimbSourceLayout

open Cryptopals.P256CarryLimb
open Cryptopals.LimbWordArithmetic
open Cryptopals.LimbArrayLoops

def wordsList (words : Words) : List Nat := [words.w0, words.w1, words.w2, words.w3]

def split (value : Nat) : List Nat :=
  (List.range 4).map (fun index => (value >>> (64 * index)) &&& (radix - 1))

def joinLoop : Nat → Nat → List Nat → Nat
  | _, accumulator, [] => accumulator
  | index, accumulator, word :: remaining =>
      joinLoop (index + 1) (accumulator + (word <<< (64 * index))) remaining

def join (words : List Nat) : Nat := joinLoop 0 0 words

theorem join_loop_exact (index accumulator : Nat) (words : List Nat) :
    joinLoop index accumulator words = accumulator + radix ^ index * packList words := by
  induction words generalizing index accumulator with
  | nil => simp [joinLoop, packList]
  | cons word remaining ih =>
      rw [joinLoop, ih, shifted_join]
      simp only [packList, pow_succ]
      ring

theorem join_exact (words : List Nat) : join words = packList words := by
  simp only [join, join_loop_exact, pow_zero, one_mul, Nat.zero_add]

theorem pack_list_exact (words : Words) : packList (wordsList words) = pack words := by
  simp only [wordsList, packList, pack]
  ring

theorem split_exact (value : Nat) : split value = wordsList (unpack value) := by
  simp only [split, shifted_word]
  norm_num [List.range_succ, wordsList, unpack, radix, Nat.div_div_eq_div_mul]

theorem split_length (value : Nat) : (split value).length = 4 := by simp [split]

theorem split_bounded (value word : Nat) (member : word ∈ split value) : word < radix := by
  rw [split_exact] at member
  have bounds := unpack_bounded value
  simp only [wordsList, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl
  · exact bounds.1
  · exact bounds.2.1
  · exact bounds.2.2.1
  · exact bounds.2.2.2

theorem join_split (value : Nat) (within : value < radix ^ 4) : join (split value) = value := by
  rw [split_exact, join_exact, pack_list_exact, pack_unpack value within]

theorem pack_injective (left right : Words) (hl : bounded left) (hr : bounded right)
    (same : pack left = pack right) : left = right := by
  cases left with
  | mk l0 l1 l2 l3 =>
      cases right with
      | mk r0 r1 r2 r3 =>
          unfold bounded pack radix at *
          norm_num at *
          omega

theorem unpack_pack (words : Words) (bound : bounded words) : unpack (pack words) = words :=
  pack_injective _ words (unpack_bounded _) bound (pack_unpack _ (pack_lt_radix_four words bound))

theorem split_prime : split Cryptopals.P256CarryFault.prime = wordsList primeWords := by
  rw [split_exact, ← primeWords_pack, unpack_pack primeWords primeWords_bounded]

def pairs (left right : Words) : List (Nat × Nat) := (wordsList left).zip (wordsList right)

theorem pairs_bounded (left right : Words) (hl : bounded left) (hr : bounded right) :
    boundedPairs (pairs left right) := by
  rcases hl with ⟨hl0, hl1, hl2, hl3⟩
  rcases hr with ⟨hr0, hr1, hr2, hr3⟩
  simp_all [boundedPairs, pairs, wordsList]

theorem sub_chain_words (left right : Words) :
    (scan subStep (pairs left right) 0).words = wordsList (subChain left right).1 := rfl

theorem sub_chain_final (left right : Words) :
    (scan subStep (pairs left right) 0).final = (subChain left right).2 := rfl

theorem add_chain_words (left right : Words) :
    (scan addStep (pairs left right) 0).words = wordsList (addChain left right).1 := rfl

theorem add_chain_final (left right : Words) :
    (scan addStep (pairs left right) 0).final = (addChain left right).2 := rfl

end Cryptopals.LimbSourceLayout
