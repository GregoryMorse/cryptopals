import Std
import Hex

/-! A pure model of compact hex and RFC 4648 Base64.
No added axioms, sorry, native_decide or external dependencies. This does not verify
either host language or its standard library. -/
namespace Cryptopals.HexToBase64

def pack (a b c : Nat) : Nat := a * 65536 + b * 256 + c

def sextets (word : Nat) : Nat × Nat × Nat × Nat :=
  (word / 262144, word / 4096 % 64, word / 64 % 64, word % 64)

-- video:block:start
theorem block_roundtrip (a b c : Nat)
    (_ha : a < 256) (_hb : b < 256) (_hc : c < 256) :
    let w := pack a b c
    let (s₀, s₁, s₂, s₃) := sextets w
    s₀ * 262144 + s₁ * 4096 + s₂ * 64 + s₃ = w := by
  simp only [pack, sextets]
  omega
-- video:block:end

theorem sextet_bounds (a b c : Nat)
    (_ha : a < 256) (_hb : b < 256) (_hc : c < 256) :
    let (s₀, s₁, s₂, s₃) := sextets (pack a b c)
    s₀ < 64 ∧ s₁ < 64 ∧ s₂ < 64 ∧ s₃ < 64 := by
  simp only [pack, sextets]
  omega

theorem hex_nibbles_roundtrip (b : Nat) (_hb : b < 256) :
    (b / 16) * 16 + b % 16 = b := by omega

theorem decoded_hex_digit_is_nibble (c : Char) (n : Nat)
    (h : hexDigit c = some n) : n < 16 := by
  by_cases hnum : '0' ≤ c ∧ c ≤ '9'
  · simp [hexDigit, hnum] at h
    rcases hnum with ⟨hlo, hhi⟩
    change ('0' : Char).val ≤ c.val at hlo
    change c.val ≤ ('9' : Char).val at hhi
    rw [UInt32.le_iff_toNat_le] at hlo hhi
    simp only [Char.toNat,
      show ('0' : Char).val.toNat = 48 by decide,
      show ('9' : Char).val.toNat = 57 by decide] at h hlo hhi
    omega
  by_cases hlow : 'a' ≤ c ∧ c ≤ 'f'
  · simp [hexDigit, hnum, hlow] at h
    rcases hlow with ⟨hlo, hhi⟩
    change ('a' : Char).val ≤ c.val at hlo
    change c.val ≤ ('f' : Char).val at hhi
    rw [UInt32.le_iff_toNat_le] at hlo hhi
    simp only [Char.toNat,
      show ('a' : Char).val.toNat = 97 by decide,
      show ('f' : Char).val.toNat = 102 by decide] at h hlo hhi
    omega
  by_cases hupp : 'A' ≤ c ∧ c ≤ 'F'
  · simp [hexDigit, hnum, hlow, hupp] at h
    rcases hupp with ⟨hlo, hhi⟩
    change ('A' : Char).val ≤ c.val at hlo
    change c.val ≤ ('F' : Char).val at hhi
    rw [UInt32.le_iff_toNat_le] at hlo hhi
    simp only [Char.toNat,
      show ('A' : Char).val.toNat = 65 by decide,
      show ('F' : Char).val.toNat = 70 by decide] at h hlo hhi
    omega
  · simp [hexDigit, hnum, hlow, hupp] at h

theorem decoded_hex_values_are_bytes (chars : List Char) (bytes : List Nat)
    (h : decodeHex chars = some bytes) : ∀ value ∈ bytes, value < 256 := by
  match chars with
  | [] =>
      simp [decodeHex] at h
      subst bytes
      simp
  | [a] =>
      simp [decodeHex] at h
  | a :: b :: rest =>
      cases ha : hexDigit a with
      | none => simp [decodeHex, ha] at h
      | some high =>
          cases hb : hexDigit b with
          | none => simp [decodeHex, ha, hb] at h
          | some low =>
              cases ht : decodeHex rest with
              | none => simp [decodeHex, ha, hb, ht] at h
              | some tail =>
                  simp [decodeHex, ha, hb, ht] at h
                  subst bytes
                  intro value hvalue
                  simp at hvalue
                  rcases hvalue with rfl | htail
                  · have hhigh := decoded_hex_digit_is_nibble a high ha
                    have hlow := decoded_hex_digit_is_nibble b low hb
                    omega
                  · exact decoded_hex_values_are_bytes rest tail ht value htail

theorem one_byte_tail (a : Nat) (_ha : a < 256) :
    let (s₀, s₁, _, _) := sextets (pack a 0 0)
    s₀ * 4 + s₁ / 16 = a ∧ s₁ % 16 = 0 := by
  simp only [pack, sextets]
  omega

theorem two_byte_tail (a b : Nat) (_ha : a < 256) (_hb : b < 256) :
    let (s₀, s₁, s₂, _) := sextets (pack a b 0)
    s₀ * 1024 + s₁ * 16 + s₂ / 4 = a * 256 + b ∧ s₂ % 4 = 0 := by
  simp only [pack, sextets]
  omega

/-- The four six-bit digits reconstruct all three source bytes, including
    byte boundaries that split across adjacent Base64 digits. -/
def unpack (s₀ s₁ s₂ s₃ : Nat) : Nat × Nat × Nat :=
  (s₀ * 4 + s₁ / 16,
   s₁ % 16 * 16 + s₂ / 4,
   s₂ % 4 * 64 + s₃)

theorem block_inverse (a b c : Nat)
    (_ha : a < 256) (hb : b < 256) (hc : c < 256) :
    let (s₀, s₁, s₂, s₃) := sextets (pack a b c)
    unpack s₀ s₁ s₂ s₃ = (a, b, c) := by
  simp only [pack, sextets, unpack, Prod.mk.injEq]
  constructor
  · omega
  constructor
  · omega
  · omega

def alphabet : List Char :=
  "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toList

def symbol (index : Nat) : Char := alphabet.getD index '?'

def encode64 : List Nat → List Char
  | [] => []
  | [a] =>
    let (s₀, s₁, _, _) := sextets (pack a 0 0)
    [symbol s₀, symbol s₁, '=', '=']
  | [a, b] =>
    let (s₀, s₁, s₂, _) := sextets (pack a b 0)
    [symbol s₀, symbol s₁, symbol s₂, '=']
  | a :: b :: c :: rest =>
    let (s₀, s₁, s₂, s₃) := sextets (pack a b c)
    [symbol s₀, symbol s₁, symbol s₂, symbol s₃] ++ encode64 rest

/-- Every complete or padded output block has exactly four symbols. -/
theorem encode64_length (xs : List Nat) :
    (encode64 xs).length = 4 * ((xs.length + 2) / 3) := by
  match xs with
  | [] => simp [encode64]
  | [a] => simp [encode64]
  | [a, b] => simp [encode64]
  | a :: b :: c :: rest =>
      have ih := encode64_length rest
      simp only [encode64, List.length_append, List.length_cons,
        List.length_nil, ih]
      omega

-- video:conversion:start
def hexToBase64 (s : String) : Option String :=
  (decodeHex s.toList).map (fun bytes => String.ofList (encode64 bytes))

-- video:conversion:end

-- video:program-input:start
def inputHex : String :=
  "49276d206b696c6c696e6720796f757220627261696e206c696b65" ++
  "206120706f69736f6e6f7573206d757368726f6f6d"

def expectedBase64 : String :=
  "SSdtIGtpbGxpbmcgeW91ciBicmFpbiBsaWtl" ++
  "IGEgcG9pc29ub3VzIG11c2hyb29t"
-- video:program-input:end

theorem challenge1_correct : hexToBase64 inputHex = some expectedBase64 := by decide
example : hexToBase64 "66" = some "Zg==" := by decide
example : hexToBase64 "666f" = some "Zm8=" := by decide
example : hexToBase64 "666f6f" = some "Zm9v" := by decide
example : hexToBase64 "" = some "" := by decide
example : hexToBase64 "f" = none := by decide
example : hexToBase64 "gg" = none := by decide
example : hexToBase64 "49 27" = none := by decide

-- video:runtime:start

def challenge1 : Bool :=
  hexToBase64 inputHex == some expectedBase64

theorem challenge1_passes : challenge1 = true := by decide

def run : IO Unit := do
  match hexToBase64 inputHex with
  | none => throw (IO.userError "Invalid hexadecimal")
  | some answer =>
      unless challenge1 do
        throw (IO.userError "Challenge 1 failed")
      IO.println answer
-- video:runtime:end

end Cryptopals.HexToBase64
