import Solution5_37
import Solution5_38
import GroupEntry

set_option autoImplicit false

/-! Complete functional verifier/dictionary composition. The mathematical
dictionary client receives public observations and supplied guesses, never
the true password. Distinct matching passwords are not assumed impossible. -/
namespace Cryptopals.SrpEntry
open FixedXor ModularArithmetic SRP

def honestProofs (modulus generator multiplier alice bob : Nat) (salt password : List Byte) :
    List Byte × List Byte :=
  let x := passwordExponent salt password
  let verifier := powMod generator x modulus
  let publicA := powMod generator alice modulus
  let publicB := serverPublic modulus generator multiplier verifier bob
  let u := scrambling publicA publicB
  (proofFor (clientSecret modulus generator multiplier publicB alice u x) salt,
   proofFor (serverSecret modulus publicA verifier u bob) salt)

theorem honest_proofs_equal (modulus generator multiplier alice bob : Nat) (salt password : List Byte)
    (positive : 0 < modulus) :
    (honestProofs modulus generator multiplier alice bob salt password).1 =
      (honestProofs modulus generator multiplier alice bob salt password).2 :=
  concrete_proof_agreement modulus generator multiplier alice bob salt password positive

theorem honest_once_accepted (modulus generator multiplier alice bob : Nat) (salt password : List Byte)
    (positive : 0 < modulus) :
    verifyOnce false (honestProofs modulus generator multiplier alice bob salt password).2
      (honestProofs modulus generator multiplier alice bob salt password).1 = (true, true) := by
  rw [honest_proofs_equal modulus generator multiplier alice bob salt password positive]
  simp [verifyOnce]

def Bad36 (modulus generator multiplier alice bob : Nat) (salt password : List Byte) : Prop :=
  (honestProofs modulus generator multiplier alice bob salt password).1 ≠
    (honestProofs modulus generator multiplier alice bob salt password).2 ∨
  verifyOnce false (honestProofs modulus generator multiplier alice bob salt password).2
    (honestProofs modulus generator multiplier alice bob salt password).1 ≠ (true, true) ∨
  (verifyOnce true (honestProofs modulus generator multiplier alice bob salt password).2
    (honestProofs modulus generator multiplier alice bob salt password).1).2 ≠ false ∨
  decodeInteger (encodeInteger alice) ≠ alice ∨ decodeInteger (encodeInteger bob) ≠ bob

theorem no_bad_36 (modulus generator multiplier alice bob : Nat) (salt password : List Byte)
    (positive : 0 < modulus) : ¬Bad36 modulus generator multiplier alice bob salt password := by
  rintro (proofMismatch | rejected | replay | aliceEncoding | bobEncoding)
  · exact proofMismatch (honest_proofs_equal modulus generator multiplier alice bob salt password positive)
  · exact rejected (honest_once_accepted modulus generator multiplier alice bob salt password positive)
  · exact replay (rejects_replay _ _)
  · exact aliceEncoding (decode_encode_integer alice)
  · exact bobEncoding (decode_encode_integer bob)

def Bad37 (modulus multiple verifier u bob : Nat) (salt : List Byte) : Prop :=
  serverSecret modulus (multiple * modulus) verifier u bob ≠ 0 ∨
  proofFor (serverSecret modulus (multiple * modulus) verifier u bob) salt ≠ proofFor 0 salt ∨
  (verifyOnce false (proofFor (serverSecret modulus (multiple * modulus) verifier u bob) salt)
    (proofFor 0 salt)).2 ≠ true ∨
  ZeroKeySRP.validPublic modulus (multiple * modulus)

theorem no_bad_37 (modulus multiple verifier u bob : Nat) (salt : List Byte)
    (positive : 0 < bob) : ¬Bad37 modulus multiple verifier u bob salt := by
  have zero := ZeroKeySRP.multiple_secret_zero modulus multiple verifier u bob positive
  rintro (wrong | proofMismatch | rejected | acceptedByGuard)
  · exact wrong zero
  · exact proofMismatch (ZeroKeySRP.concrete_password_free_proof modulus multiple verifier u bob salt positive)
  · apply rejected
    rw [zero]
    simp [verifyOnce]
  · exact ZeroKeySRP.hardened_rejects_multiples modulus multiple acceptedByGuard

theorem concrete_dictionary_iff (modulus generator publicA bob u : Nat)
    (salt captured : List Byte) (words : List (List Byte)) (word : List Byte) :
    word ∈ DictionarySRP.concreteGuesses modulus generator publicA bob u salt captured words ↔
      word ∈ words ∧ proofFor (DictionarySRP.candidate modulus generator publicA bob u
        (passwordExponent salt word)) salt = captured := by
  exact FiniteSearch.mem_matching _ _ _ _

theorem concrete_dictionary_length (modulus generator publicA bob u : Nat)
    (salt captured : List Byte) (words : List (List Byte)) :
    (DictionarySRP.concreteGuesses modulus generator publicA bob u salt captured words).length ≤ words.length := by
  exact List.length_filter_le _ _

theorem concrete_dictionary_nonempty (modulus generator alice bob u : Nat)
    (salt : List Byte) (words : List (List Byte)) (password : List Byte) (inside : password ∈ words) :
    DictionarySRP.concreteGuesses modulus generator (powMod generator alice modulus) bob u salt
      (proofFor (DictionarySRP.client modulus generator alice bob u (passwordExponent salt password)) salt) words ≠ [] := by
  have member := DictionarySRP.concrete_password_found modulus generator alice bob u salt words password inside
  intro empty
  rw [empty] at member
  cases member

theorem unique_dictionary_readout (modulus generator publicA bob u : Nat)
    (salt captured : List Byte) (words : List (List Byte)) (password : List Byte)
    (inside : password ∈ words)
    (agrees : proofFor (DictionarySRP.candidate modulus generator publicA bob u (passwordExponent salt password)) salt = captured)
    (unique : ∀ word ∈ words, proofFor (DictionarySRP.candidate modulus generator publicA bob u
      (passwordExponent salt word)) salt = captured → word = password) :
    (DictionarySRP.concreteGuesses modulus generator publicA bob u salt captured words).head? = some password := by
  exact FiniteSearch.unique_first_match _ _ _ _ inside agrees unique

def dictionaryModularWork (modulus generator publicA bob u : Nat) (salt : List Byte) (word : List Byte) : Nat :=
  let x := passwordExponent salt word
  let v := powMod generator x modulus
  let vu := powMod v u modulus
  (GroupEntry.countedPower generator x modulus).2 +
    (GroupEntry.countedPower v u modulus).2 + (GroupEntry.countedPower (publicA * vu) bob modulus).2

theorem dictionary_word_work (modulus generator publicA bob u : Nat) (salt word : List Byte) :
    dictionaryModularWork modulus generator publicA bob u salt word ≤
      2 * ((passwordExponent salt word).log2 + u.log2 + bob.log2 + 3) := by
  have x := GroupEntry.multiplication_cap generator (passwordExponent salt word) modulus
  have inner := GroupEntry.multiplication_cap (powMod generator (passwordExponent salt word) modulus) u modulus
  have outer := GroupEntry.multiplication_cap
    (publicA * powMod (powMod generator (passwordExponent salt word) modulus) u modulus) bob modulus
  dsimp only [dictionaryModularWork]
  omega

theorem dictionary_total_work (modulus generator publicA bob u : Nat) (salt : List Byte)
    (words : List (List Byte)) :
    (words.map (dictionaryModularWork modulus generator publicA bob u salt)).sum ≤
      (words.map (fun word => 2 * ((passwordExponent salt word).log2 + u.log2 + bob.log2 + 3))).sum := by
  induction words with
  | nil => simp
  | cons word rest ih =>
    simp only [List.map_cons, List.sum_cons]
    exact Nat.add_le_add (dictionary_word_work modulus generator publicA bob u salt word) ih

def Bad38 (modulus generator alice bob u : Nat) (salt : List Byte)
    (words : List (List Byte)) (password : List Byte) : Prop :=
  let captured := proofFor (DictionarySRP.client modulus generator alice bob u (passwordExponent salt password)) salt
  let matchedWords := DictionarySRP.concreteGuesses modulus generator (powMod generator alice modulus) bob u salt captured words
  password ∉ matchedWords ∨ matchedWords = [] ∨ ¬matchedWords.length ≤ words.length ∨
    ¬∀ word, word ∈ matchedWords ↔ word ∈ words ∧
      proofFor (DictionarySRP.candidate modulus generator (powMod generator alice modulus) bob u
        (passwordExponent salt word)) salt = captured

theorem no_bad_38 (modulus generator alice bob u : Nat) (salt : List Byte)
    (words : List (List Byte)) (password : List Byte) (inside : password ∈ words) :
    ¬Bad38 modulus generator alice bob u salt words password := by
  dsimp only [Bad38]
  rintro (missing | empty | length | candidates)
  · exact missing (DictionarySRP.concrete_password_found modulus generator alice bob u salt words password inside)
  · exact concrete_dictionary_nonempty modulus generator alice bob u salt words password inside empty
  · exact length (concrete_dictionary_length _ _ _ _ _ _ _ _)
  · exact candidates (fun word => concrete_dictionary_iff _ _ _ _ _ _ _ _ word)

end Cryptopals.SrpEntry
