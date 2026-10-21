import Solution5_36
import FiniteSearch

namespace Cryptopals.DictionarySRP
open Cryptopals.ModularArithmetic Cryptopals.SRP Cryptopals.FiniteSearch

def client (modulus generator alice bob scrambling passwordExponent : Nat) :=
  powMod (powMod generator bob modulus) (alice + scrambling * passwordExponent) modulus

def candidate (modulus generator peerValue bob scrambling guess : Nat) :=
  serverSecret modulus peerValue (powMod generator guess modulus) scrambling bob

theorem correct_guess_reconstructs (modulus generator alice bob scrambling passwordExponent : Nat) :
    candidate modulus generator (powMod generator alice modulus) bob scrambling passwordExponent =
      client modulus generator alice bob scrambling passwordExponent := by
  unfold candidate client
  rw [server_secret_exponent, nested_power, Nat.mul_comm bob]

theorem chosen_one_simplifies (modulus generator alice passwordExponent : Nat) :
    candidate modulus generator (powMod generator alice modulus) 1 1 passwordExponent =
      powMod generator (alice + passwordExponent) modulus := by
  unfold candidate
  rw [server_secret_exponent]
  simp

def guesses [DecidableEq Tag] (proof : Nat → Tag) (exponent : Word → Nat)
    (modulus generator peerValue bob scrambling : Nat) (captured : Tag) (words : List Word) :=
  matching (fun word => proof (candidate modulus generator peerValue bob scrambling (exponent word))) captured words

theorem returned_guesses_match [DecidableEq Tag] (proof : Nat → Tag) (exponent : Word → Nat)
    (modulus generator peerValue bob scrambling : Nat) (captured : Tag) (words : List Word) (word : Word)
    (found : word ∈ guesses proof exponent modulus generator peerValue bob scrambling captured words) :
    proof (candidate modulus generator peerValue bob scrambling (exponent word)) = captured :=
  matching_sound (fun w => proof (candidate modulus generator peerValue bob scrambling (exponent w)))
    captured words word found

theorem password_in_dictionary_found [DecidableEq Tag] (proof : Nat → Tag) (exponent : Word → Nat)
    (modulus generator alice bob scrambling : Nat) (words : List Word) (password : Word)
    (inside : password ∈ words) :
    password ∈ guesses proof exponent modulus generator (powMod generator alice modulus) bob scrambling
      (proof (client modulus generator alice bob scrambling (exponent password))) words := by
  apply matching_complete _ _ _ _ inside
  rw [correct_guess_reconstructs]

def concreteGuesses (modulus generator peerValue bob scrambling : Nat)
    (salt captured : List Cryptopals.FixedXor.Byte)
    (words : List (List Cryptopals.FixedXor.Byte)) :
    List (List Cryptopals.FixedXor.Byte) :=
  guesses (fun secret => proofFor secret salt) (passwordExponent salt)
    modulus generator peerValue bob scrambling captured words

/-- A candidate list containing the real password contains a matching result
    for the concrete handwritten SHA-256/HMAC transcript. -/
theorem concrete_password_found (modulus generator alice bob scrambling : Nat)
    (salt : List Cryptopals.FixedXor.Byte)
    (words : List (List Cryptopals.FixedXor.Byte))
    (password : List Cryptopals.FixedXor.Byte) (inside : password ∈ words) :
    password ∈ concreteGuesses modulus generator (powMod generator alice modulus)
      bob scrambling salt
      (proofFor (client modulus generator alice bob scrambling
        (passwordExponent salt password)) salt) words := by
  exact password_in_dictionary_found (fun secret => proofFor secret salt)
    (passwordExponent salt) modulus generator alice bob scrambling words password inside

theorem concrete_returned_matches (modulus generator peerValue bob scrambling : Nat)
    (salt captured : List Cryptopals.FixedXor.Byte)
    (words : List (List Cryptopals.FixedXor.Byte))
    (word : List Cryptopals.FixedXor.Byte)
    (found : word ∈ concreteGuesses modulus generator peerValue bob scrambling
      salt captured words) :
    proofFor (candidate modulus generator peerValue bob scrambling
      (passwordExponent salt word)) salt = captured := by
  exact returned_guesses_match (fun secret => proofFor secret salt)
    (passwordExponent salt) modulus generator peerValue bob scrambling captured words word found

/-- Distinct passwords with the same transcript remain candidates. -/
theorem collisions_retained [DecidableEq Tag] (model : Word → Tag) (captured : Tag)
    (words : List Word) (first second : Word) (firstIn : first ∈ words) (secondIn : second ∈ words)
    (firstMatch : model first = captured) (secondMatch : model second = captured) :
    first ∈ matching model captured words ∧ second ∈ matching model captured words :=
  ⟨matching_complete _ _ _ _ firstIn firstMatch, matching_complete _ _ _ _ secondIn secondMatch⟩

def run : IO Unit := IO.println s!"Dictionary candidate x=7: {candidate 37 2 (powMod 2 5 37) 1 1 7}"
end Cryptopals.DictionarySRP
