import Solution4_28
import FiniteSearch

/-! SHA-1 continuation resumes the state disclosed by an observed prefix MAC. -/
namespace Cryptopals.SHA1Extension
open Cryptopals.MerkleDamgard
theorem forgery_equation (publicState : Cryptopals.SHA1.State) (oldPadded newPadded : List Block)
    (observed : process Cryptopals.SHA1.compress Cryptopals.SHA1.initial oldPadded = publicState) :
    process Cryptopals.SHA1.compress Cryptopals.SHA1.initial (oldPadded ++ newPadded) =
      process Cryptopals.SHA1.compress publicState newPadded :=
  length_extension _ _ _ _ _ observed
def matchingGuesses (verify : Nat → Bool) (candidates : List Nat) : List Nat :=
  Cryptopals.FiniteSearch.matching verify true candidates
theorem successful_guess_included (verify : Nat → Bool) (candidates : List Nat) (guess : Nat)
    (inside : guess ∈ candidates) (accepted : verify guess = true) :
    guess ∈ matchingGuesses verify candidates :=
  Cryptopals.FiniteSearch.matching_complete _ _ _ _ inside accepted
theorem returned_forgery_accepted (verify : Nat → Bool) (candidates : List Nat) (guess : Nat)
    (found : (matchingGuesses verify candidates).head? = some guess) : verify guess = true :=
  (Cryptopals.FiniteSearch.first_match_sound _ _ _ _ found).2
theorem guessed_prefix_alignment (keyLength messageLength : Nat) :
    (keyLength + messageLength + (glue true (keyLength + messageLength)).length) % 64 = 0 :=
  padded_length_aligned _ _
def resume (publicState : Cryptopals.SHA1.State) (processed : Nat) (suffix : List Cryptopals.FixedXor.Byte) :
    Cryptopals.SHA1.State :=
  process Cryptopals.SHA1.compress publicState (blocks (suffix ++ glue true (processed + suffix.length)))

theorem actual_prefix_mac_extension (key message suffix : List Cryptopals.FixedXor.Byte) :
    Cryptopals.SHA1.prefixMac key
      (message ++ glue true (key.length + message.length) ++ suffix) =
      resume (Cryptopals.SHA1.prefixMac key message)
        (key.length + message.length + (glue true (key.length + message.length)).length) suffix := by
  simpa only [Cryptopals.SHA1.prefixMac, Cryptopals.SHA1.digest, resume,
    List.length_append, List.append_assoc] using
      forged_bytes_continue Cryptopals.SHA1.compress Cryptopals.SHA1.initial true (key ++ message) suffix

def run : IO Unit := IO.println "SHA-1 extension: resume the public state after guessed-prefix glue padding."
end Cryptopals.SHA1Extension
