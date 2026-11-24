import GF128WordRoot
import GF128Bytes
import GCM65ByteChunks

set_option autoImplicit false

/-! The finite-field polynomial equality after explicit length-block framing
and the two host word-conversion conventions. Authentication equations and
equal block counts are stated as hypotheses. -/
namespace Cryptopals.GCM63FramedPolynomial

abbrev Word := GF128Bit.Word

def rawFramed (aad ciphertext : List Word) (aadBytes ciphertextBytes : Nat) :
    List Word :=
  aad ++ ciphertext ++ [GCMLengthExtension.lengthWord aadBytes ciphertextBytes]

def pythonFramed (aad ciphertext : List Word) (aadBytes ciphertextBytes : Nat) :
    List Word :=
  (rawFramed aad ciphertext aadBytes ciphertextBytes).map GF128Bytes.reverseByBytes

def csharpFramed (aad ciphertext : List Word) (aadBytes ciphertextBytes : Nat) :
    List Word :=
  (rawFramed aad ciphertext aadBytes ciphertextBytes).map
    GF128Bytes.reverseByCSharpByteLoop

theorem host_field_words_agree (aad ciphertext : List Word)
    (aadBytes ciphertextBytes : Nat) :
    pythonFramed aad ciphertext aadBytes ciphertextBytes =
      csharpFramed aad ciphertext aadBytes ciphertextBytes := by
  simp [pythonFramed, csharpFramed, GF128Bytes.reverseByBytes_eq_blockToField,
    GF128Bytes.reverseByCSharpByteLoop_eq_blockToField]

theorem framed_lengths_agree (aad left right : List Word)
    (aadBytes leftBytes rightBytes : Nat)
    (sameCount : left.length = right.length) :
    (pythonFramed aad left aadBytes leftBytes).length =
      (csharpFramed aad right aadBytes rightBytes).length := by
  simp [pythonFramed, csharpFramed, rawFramed, sameCount]

theorem length_field_word_agrees (aadBytes leftBytes rightBytes : Nat)
    (sameBytes : leftBytes = rightBytes) :
    GF128Bit.blockToField (GCMLengthExtension.lengthWord aadBytes leftBytes) =
      GF128Bit.blockToField (GCMLengthExtension.lengthWord aadBytes rightBytes) := by
  rw [sameBytes]

theorem framed_field_polynomial_root
    (aad left right : List Word) (aadBytes leftBytes rightBytes : Nat)
    (leftTag rightTag mask key : Word)
    (sameCount : left.length = right.length)
    (sameBytes : leftBytes = rightBytes)
    (leftAuthentic : leftTag = mask ^^^ GCMNonceReuse.ghashWords key
      (pythonFramed aad left aadBytes leftBytes))
    (rightAuthentic : rightTag = mask ^^^ GCMNonceReuse.ghashWords key
      (csharpFramed aad right aadBytes rightBytes)) :
    GF128Bit.blockToField (GCMLengthExtension.lengthWord aadBytes leftBytes) =
      GF128Bit.blockToField (GCMLengthExtension.lengthWord aadBytes rightBytes) ∧
    (GF128WordPolynomial.denote
      (GCMNonceReuse.authenticationPolynomialWords
        (pythonFramed aad left aadBytes leftBytes)
        (csharpFramed aad right aadBytes rightBytes)
        (leftTag ^^^ rightTag))).eval (GF128Rabin.wordToField key) = 0 := by
  refine ⟨length_field_word_agrees aadBytes leftBytes rightBytes sameBytes, ?_⟩
  exact GF128WordRoot.true_key_denote_root
    (pythonFramed aad left aadBytes leftBytes)
    (csharpFramed aad right aadBytes rightBytes)
    leftTag rightTag mask key
    (framed_lengths_agree aad left right aadBytes leftBytes rightBytes sameCount)
    leftAuthentic rightAuthentic

end Cryptopals.GCM63FramedPolynomial
