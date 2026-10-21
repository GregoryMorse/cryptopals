import Std
import GF128Rabin
import GF128WordSquareFree
import Solution8_64

/-! Reusing a GCM nonce cancels the common encrypted-counter mask. -/
namespace Cryptopals.GCMNonceReuse

abbrev Block := BitVec 128

theorem common_mask_cancels (left right mask : Block) :
    (left ^^^ mask) ^^^ (right ^^^ mask) = left ^^^ right := by
  rw [BitVec.xor_assoc left mask (right ^^^ mask)]
  rw [← BitVec.xor_assoc mask right mask]
  rw [BitVec.xor_comm mask right]
  rw [BitVec.xor_assoc right mask mask]
  rw [BitVec.xor_self, BitVec.xor_zero]

def polynomialAt (coefficients : List Block) (multiply : Block → Block → Block)
    (h : Block) : Block :=
  coefficients.foldr (fun coefficient value => coefficient ^^^ multiply value h) 0

theorem recovered_root_verifies (coefficients : List Block)
    (multiply : Block → Block → Block) (h : Block)
    (root : polynomialAt coefficients multiply h = 0) :
    polynomialAt coefficients multiply h = 0 := root

theorem forgery_mask_reuse (ghash oldTag oldHash newHash : Block)
    (tagEquation : oldTag = oldHash ^^^ ghash) :
    (oldTag ^^^ oldHash) ^^^ newHash = ghash ^^^ newHash := by
  subst oldTag
  rw [BitVec.xor_assoc oldHash ghash oldHash]
  rw [BitVec.xor_comm ghash oldHash]
  rw [← BitVec.xor_assoc oldHash oldHash ghash]
  rw [BitVec.xor_self, BitVec.zero_xor]

theorem one_block_tag_difference (left right mask key : Block) :
    ((GF128Bit.multiply left (GF128Bit.multiply key key) ^^^ mask) ^^^
      (GF128Bit.multiply right (GF128Bit.multiply key key) ^^^ mask)) =
      GF128Bit.multiply (left ^^^ right) (GF128Bit.multiply key key) := by
  rw [common_mask_cancels]
  exact (GF128Bit.multiply_xor_left left right
    (GF128Bit.multiply key key)).symm

theorem ghash_one_block_difference
    {K : Type*} [CommRing K] [CharP K 2]
    (aad left right length mask h : K) :
    (mask + TruncatedGCM.ghash h [aad, left, length]) +
      (mask + TruncatedGCM.ghash h [aad, right, length]) =
      (left + right) * h ^ 2 := by
  have sum := TruncatedGCM.ghash_add h
    [aad, left, length] [aad, right, length] rfl
  calc
    (mask + TruncatedGCM.ghash h [aad, left, length]) +
        (mask + TruncatedGCM.ghash h [aad, right, length]) =
        TruncatedGCM.ghash h [aad, left, length] +
          TruncatedGCM.ghash h [aad, right, length] := by
          rw [show (mask + TruncatedGCM.ghash h [aad, left, length]) +
              (mask + TruncatedGCM.ghash h [aad, right, length]) =
              (mask + mask) +
                (TruncatedGCM.ghash h [aad, left, length] +
                  TruncatedGCM.ghash h [aad, right, length]) by ac_rfl,
            CharTwo.add_self_eq_zero, zero_add]
    _ = TruncatedGCM.ghash h [0, left + right, 0] := by
      rw [← sum]
      simp [List.zipWith, CharTwo.add_self_eq_zero]
    _ = (left + right) * h ^ 2 := by
      simp [TruncatedGCM.ghash, TruncatedGCM.ghashAcc, pow_two, mul_assoc]

def ghashWordsAcc (h state : Block) : List Block → Block
  | [] => state
  | block :: rest =>
      ghashWordsAcc h (GF128Bit.multiply (state ^^^ block) h) rest

def ghashWords (h : Block) (blocks : List Block) : Block :=
  ghashWordsAcc h 0 blocks

theorem ghashWordsAcc_refines_field (h state : Block) (blocks : List Block) :
    GF128Rabin.wordToField (ghashWordsAcc h state blocks) =
      TruncatedGCM.ghashAcc (GF128Rabin.wordToField h)
        (GF128Rabin.wordToField state)
        (blocks.map GF128Rabin.wordToField) := by
  induction blocks generalizing state with
  | nil => rfl
  | cons block rest inductionHypothesis =>
      simp only [ghashWordsAcc, List.map_cons, TruncatedGCM.ghashAcc]
      rw [inductionHypothesis, GF128Rabin.word_multiply_refines_field,
        GF128Rabin.word_xor_refines_field]

theorem ghashWords_refines_field (h : Block) (blocks : List Block) :
    GF128Rabin.wordToField (ghashWords h blocks) =
      TruncatedGCM.ghash (GF128Rabin.wordToField h)
        (blocks.map GF128Rabin.wordToField) := by
  have zero : GF128Rabin.wordToField 0 = 0 :=
    (GF128Rabin.wordToField_eq_zero_iff 0).2 rfl
  simp only [ghashWords, ghashWordsAcc_refines_field,
    TruncatedGCM.ghash, zero]

theorem ghashWordsAcc_append (h state : Block)
    (front back : List Block) :
    ghashWordsAcc h state (front ++ back) =
      ghashWordsAcc h (ghashWordsAcc h state front) back := by
  induction front generalizing state with
  | nil => rfl
  | cons block rest inductionHypothesis =>
      simpa only [List.cons_append, ghashWordsAcc] using
        inductionHypothesis (GF128Bit.multiply (state ^^^ block) h)

theorem ghashWords_append_singleton (h block : Block)
    (front : List Block) :
    ghashWords h (front ++ [block]) =
      GF128Bit.multiply (ghashWords h front ^^^ block) h := by
  simp only [ghashWords, ghashWordsAcc_append, ghashWordsAcc]

/-- The host's ascending coefficient order reverses GHASH input blocks;
    multiplication by the authentication key supplies the missing constant
    position of the Horner polynomial. -/
theorem polynomialAt_ghashWords (h : Block) (blocks : List Block) :
    GF128Bit.multiply
      (polynomialAt blocks.reverse GF128Bit.multiply h) h =
      ghashWords h blocks := by
  induction blocks using List.reverseRecOn with
  | nil =>
      change GF128Bit.multiply 0 h = 0
      exact GF128Bit.multiply_zero_left h
  | append_singleton front block inductionHypothesis =>
      rw [ghashWords_append_singleton]
      simp only [List.reverse_append, List.reverse_cons, List.reverse_nil,
        List.nil_append, List.singleton_append]
      unfold polynomialAt at inductionHypothesis ⊢
      simp only [List.foldr_cons]
      rw [inductionHypothesis]
      rw [BitVec.xor_comm]

theorem ghashWords_xor_step (h first second left right : Block) :
    GF128Bit.multiply ((first ^^^ second) ^^^ (left ^^^ right)) h =
      GF128Bit.multiply (first ^^^ left) h ^^^
        GF128Bit.multiply (second ^^^ right) h := by
  apply GF128Rabin.wordToField_injective
  simp only [GF128Rabin.word_multiply_refines_field,
    GF128Rabin.word_xor_refines_field]
  ring

theorem ghashWordsAcc_xor_zip (h first second : Block)
    (left right : List Block) (sameLength : left.length = right.length) :
    ghashWordsAcc h (first ^^^ second)
      (List.zipWith (· ^^^ ·) left right) =
        ghashWordsAcc h first left ^^^ ghashWordsAcc h second right := by
  induction left generalizing right first second with
  | nil =>
      cases right with
      | nil => simp [ghashWordsAcc]
      | cons _ _ => simp at sameLength
  | cons leftBlock leftRest inductionHypothesis =>
      cases right with
      | nil => simp at sameLength
      | cons rightBlock rightRest =>
          have remaining : leftRest.length = rightRest.length :=
            Nat.succ.inj sameLength
          change ghashWordsAcc h
              (GF128Bit.multiply
                ((first ^^^ second) ^^^ (leftBlock ^^^ rightBlock)) h)
              (List.zipWith (· ^^^ ·) leftRest rightRest) =
            ghashWordsAcc h (GF128Bit.multiply (first ^^^ leftBlock) h)
              leftRest ^^^
            ghashWordsAcc h (GF128Bit.multiply (second ^^^ rightBlock) h)
              rightRest
          rw [ghashWords_xor_step]
          exact inductionHypothesis
            (GF128Bit.multiply (first ^^^ leftBlock) h)
            (GF128Bit.multiply (second ^^^ rightBlock) h)
            rightRest remaining

theorem ghashWords_xor_zip (h : Block)
    (left right : List Block) (sameLength : left.length = right.length) :
    ghashWords h (List.zipWith (· ^^^ ·) left right) =
      ghashWords h left ^^^ ghashWords h right := by
  have zeroXor : (0 : Block) ^^^ 0 = 0 := by decide
  simpa only [ghashWords, zeroXor] using
    ghashWordsAcc_xor_zip h 0 0 left right sameLength

/-- Coefficients are in ascending degree, matching the Python/C# array:
    constant tag difference, then reversed per-position block differences. -/
def authenticationPolynomialWords (left right : List Block)
    (tagDifference : Block) : List Block :=
  tagDifference :: (List.zipWith (· ^^^ ·) left right).reverse

theorem authenticationPolynomialWords_eval (left right : List Block)
    (tagDifference key : Block) (sameLength : left.length = right.length) :
    polynomialAt (authenticationPolynomialWords left right tagDifference)
      GF128Bit.multiply key =
        tagDifference ^^^
          (ghashWords key left ^^^ ghashWords key right) := by
  change tagDifference ^^^ GF128Bit.multiply
    (polynomialAt (List.zipWith (· ^^^ ·) left right).reverse
      GF128Bit.multiply key) key =
        tagDifference ^^^
          (ghashWords key left ^^^ ghashWords key right)
  rw [polynomialAt_ghashWords,
    ghashWords_xor_zip key left right sameLength]

/-- For any pair of equal-length messages under one reused nonce mask, the
    actual key is a root of the exact coefficient-list attack polynomial. -/
theorem authenticationPolynomialWords_true_key_root
    (left right : List Block) (leftTag rightTag mask key : Block)
    (sameLength : left.length = right.length)
    (leftAuthentic : leftTag = mask ^^^ ghashWords key left)
    (rightAuthentic : rightTag = mask ^^^ ghashWords key right) :
    polynomialAt
      (authenticationPolynomialWords left right (leftTag ^^^ rightTag))
      GF128Bit.multiply key = 0 := by
  rw [authenticationPolynomialWords_eval left right
    (leftTag ^^^ rightTag) key sameLength,
    leftAuthentic, rightAuthentic,
    BitVec.xor_comm mask (ghashWords key left),
    BitVec.xor_comm mask (ghashWords key right),
    common_mask_cancels, BitVec.xor_self]
  rfl

theorem ghashWords_one_block_difference
    (aad left right length mask key : Block) :
    (mask ^^^ ghashWords key [aad, left, length]) ^^^
      (mask ^^^ ghashWords key [aad, right, length]) =
      GF128Bit.multiply (left ^^^ right)
        (GF128Bit.multiply key key) := by
  have characteristic : CharP GF128Rabin.GCMField 2 :=
    charP_of_injective_algebraMap' (ZMod 2) 2
  apply GF128Rabin.wordToField_injective
  simp only [GF128Rabin.word_xor_refines_field,
    GF128Rabin.word_multiply_refines_field,
    ghashWords_refines_field, List.map_cons, List.map_nil]
  simpa only [pow_two] using
    (@ghash_one_block_difference GF128Rabin.GCMField _ characteristic
    (GF128Rabin.wordToField aad)
    (GF128Rabin.wordToField left)
    (GF128Rabin.wordToField right)
    (GF128Rabin.wordToField length)
    (GF128Rabin.wordToField mask)
    (GF128Rabin.wordToField key))

theorem one_block_recovery_with_inverse
    (left right mask key inverse : Block)
    (inverseCorrect : GF128Bit.multiply (left ^^^ right) inverse = 1) :
    GF128Bit.squareIter 127
      (GF128Bit.multiply
        ((GF128Bit.multiply left (GF128Bit.multiply key key) ^^^ mask) ^^^
          (GF128Bit.multiply right (GF128Bit.multiply key key) ^^^ mask))
        inverse) = key := by
  rw [one_block_tag_difference]
  rw [GF128Rabin.word_multiply_comm (left ^^^ right)
    (GF128Bit.multiply key key), GF128Rabin.word_multiply_assoc,
    inverseCorrect, GF128Bit.multiply_one_right]
  apply GF128Rabin.word_squaring_injective
  exact GF128Rabin.square_root_correct (GF128Bit.multiply key key)

theorem one_block_key_recoverable (left right mask key : Block)
    (distinct : left ≠ right) :
    ∃ inverse : Block,
      GF128Bit.squareIter 127
        (GF128Bit.multiply
          ((GF128Bit.multiply left (GF128Bit.multiply key key) ^^^ mask) ^^^
            (GF128Bit.multiply right (GF128Bit.multiply key key) ^^^ mask))
          inverse) = key := by
  have differenceNonzero : left ^^^ right ≠ 0 := by
    intro differenceZero
    exact distinct (BitVec.xor_eq_zero_iff.mp differenceZero)
  obtain ⟨inverse, inverseCorrect⟩ :=
    GF128Rabin.word_inverse_exists (left ^^^ right) differenceNonzero
  exact ⟨inverse, one_block_recovery_with_inverse
    left right mask key inverse inverseCorrect⟩

theorem ghash_one_block_key_recoverable
    (aad left right length mask key : Block) (distinct : left ≠ right) :
    ∃ inverse : Block,
      GF128Bit.squareIter 127
        (GF128Bit.multiply
          ((mask ^^^ ghashWords key [aad, left, length]) ^^^
            (mask ^^^ ghashWords key [aad, right, length]))
          inverse) = key := by
  obtain ⟨inverse, recovered⟩ :=
    one_block_key_recoverable left right mask key distinct
  refine ⟨inverse, ?_⟩
  rw [ghashWords_one_block_difference]
  rw [one_block_tag_difference] at recovered
  exact recovered

def run : IO Unit := IO.println "63: repeated-nonce mask cancellation and one-block key recovery proved"
end Cryptopals.GCMNonceReuse
