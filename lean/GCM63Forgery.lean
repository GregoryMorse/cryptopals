import GF128OneBlockUnique

/-! The last step of Challenge 63: transfer a recovered GHASH key to a fresh
    ciphertext under the reused nonce's encrypted-counter mask. -/
namespace Cryptopals.GCM63Forgery

open GF128WordRoot
open GF128WordPolynomial

abbrev Word := GF128Bit.Word

structure Packet where
  blocks : List Word
  tag : Word
  deriving DecidableEq

/-- This is the tag computation in both hosts' attack routines. The nonce and
    AAD stay fixed, so `blocks` includes the padded AAD and length block. -/
def forgeTag (key : Word) (captured : Packet) (newBlocks : List Word) : Word :=
  captured.tag ^^^ GCMNonceReuse.ghashWords key captured.blocks ^^^
    GCMNonceReuse.ghashWords key newBlocks

def forge (key : Word) (captured : Packet) (newBlocks : List Word) : Packet :=
  ⟨newBlocks, forgeTag key captured newBlocks⟩

def authentic (key mask : Word) (packet : Packet) : Prop :=
  packet.tag = mask ^^^ GCMNonceReuse.ghashWords key packet.blocks

theorem forge_authentic (key mask : Word) (captured : Packet)
    (newBlocks : List Word) (h : authentic key mask captured) :
    authentic key mask (forge key captured newBlocks) := by
  unfold authentic at h ⊢
  unfold forge forgeTag
  simp only
  rw [h]
  apply GF128Rabin.wordToField_injective
  simp only [GF128Rabin.word_xor_refines_field]
  ring_nf
  simp [CharTwo.two_eq_zero]

theorem forge_fresh (key : Word) (captured : Packet)
    (newBlocks : List Word) (different : newBlocks ≠ captured.blocks) :
    forge key captured newBlocks ≠ captured := by
  intro equal
  exact different (congrArg Packet.blocks equal)

/-- The source-shaped attack first factors two general transcripts, checks the
    third, certifies the result using a chosen one-block pair, then changes a
    ciphertext and recomputes its tag. The theorem includes the existence and
    correctness of the factorization result and the victim's acceptance. -/
def attack (left right third : Packet) (newBlocks : List Word)
    (oneBlockKey : Word)
    (nonempty :
      trimWords (GCMNonceReuse.authenticationPolynomialWords
        left.blocks right.blocks (left.tag ^^^ right.tag)) ≠ [])
    : Option Packet :=
  (recoverKeyWithCertificate left.blocks right.blocks third.blocks
    left.tag right.tag third.tag oneBlockKey nonempty).map
      (fun key => forge key left newBlocks)

theorem attack_accepts (left right third : Packet)
    (newBlocks : List Word) (key mask : Word)
    (sameLength : left.blocks.length = right.blocks.length)
    (leftAuthentic : authentic key mask left)
    (rightAuthentic : authentic key mask right)
    (thirdAuthentic : authentic key mask third)
    (nonempty :
      trimWords (GCMNonceReuse.authenticationPolynomialWords
        left.blocks right.blocks (left.tag ^^^ right.tag)) ≠ [])
    (aad chosenLeft chosenRight length inverse : Word)
    (inverseCorrect :
      GF128Bit.multiply (chosenLeft ^^^ chosenRight) inverse = 1) :
    ∃ forged,
      attack left right third newBlocks
        (chosenOneBlockCertificate
          (mask ^^^ GCMNonceReuse.ghashWords key [aad, chosenLeft, length])
          (mask ^^^ GCMNonceReuse.ghashWords key [aad, chosenRight, length])
          inverse) nonempty = some forged ∧
      authentic key mask forged ∧
      forged.blocks = newBlocks := by
  have recovered := recoverKeyWithChosenPair_correct
    left.blocks right.blocks third.blocks left.tag right.tag third.tag
    mask key sameLength leftAuthentic rightAuthentic thirdAuthentic
    nonempty aad chosenLeft chosenRight length inverse inverseCorrect
  refine ⟨forge key left newBlocks, ?_, ?_, rfl⟩
  · simp only [attack, recovered, Option.map_some]
  · exact forge_authentic key mask left newBlocks leftAuthentic

theorem attack_accepts_fresh (left right third : Packet)
    (newBlocks : List Word) (key mask : Word)
    (sameLength : left.blocks.length = right.blocks.length)
    (leftAuthentic : authentic key mask left)
    (rightAuthentic : authentic key mask right)
    (thirdAuthentic : authentic key mask third)
    (nonempty :
      trimWords (GCMNonceReuse.authenticationPolynomialWords
        left.blocks right.blocks (left.tag ^^^ right.tag)) ≠ [])
    (different : newBlocks ≠ left.blocks)
    (aad chosenLeft chosenRight length inverse : Word)
    (inverseCorrect :
      GF128Bit.multiply (chosenLeft ^^^ chosenRight) inverse = 1) :
    ∃ forged,
      attack left right third newBlocks
        (chosenOneBlockCertificate
          (mask ^^^ GCMNonceReuse.ghashWords key [aad, chosenLeft, length])
          (mask ^^^ GCMNonceReuse.ghashWords key [aad, chosenRight, length])
          inverse) nonempty = some forged ∧
      authentic key mask forged ∧
      forged ≠ left := by
  obtain ⟨forged, result, accepted, blocks⟩ :=
    attack_accepts left right third newBlocks key mask sameLength
      leftAuthentic rightAuthentic thirdAuthentic nonempty
      aad chosenLeft chosenRight length inverse inverseCorrect
  refine ⟨forged, result, accepted, ?_⟩
  intro equal
  exact different (blocks.symm.trans (congrArg Packet.blocks equal))

end Cryptopals.GCM63Forgery
