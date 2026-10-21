import ModularArithmetic
import SHA256

namespace Cryptopals.SRP
open Cryptopals.ModularArithmetic

/-- Modular subtraction expressed without truncated natural subtraction. -/
def subtractMod (value subtract modulus : Nat) := (value + (modulus - subtract % modulus)) % modulus
def serverPublic (modulus generator multiplier verifier bob : Nat) :=
  (multiplier * verifier + powMod generator bob modulus) % modulus
def serverSecret (modulus peerValue verifier scrambling bob : Nat) :=
  powMod (peerValue * powMod verifier scrambling modulus) bob modulus
def clientSecret (modulus generator multiplier peerValue alice scrambling passwordExponent : Nat) :=
  powMod (subtractMod peerValue (multiplier * powMod generator passwordExponent modulus) modulus)
    (alice + scrambling * passwordExponent) modulus

theorem subtraction_cancels (addend value modulus : Nat) (positive : 0 < modulus) :
    subtractMod ((addend + value) % modulus) addend modulus = value % modulus := by
  unfold subtractMod
  have complement : addend % modulus + (modulus - addend % modulus) = modulus := by
    have := Nat.mod_lt addend positive
    omega
  calc
    ((addend + value) % modulus + (modulus - addend % modulus)) % modulus =
        ((addend + value) + (modulus - addend % modulus)) % modulus := by
          simp only [Nat.add_mod, Nat.mod_mod]
    _ = ((addend % modulus + value) + (modulus - addend % modulus)) % modulus := by
          simp only [Nat.add_mod, Nat.mod_mod]
    _ = (value + modulus) % modulus := by
          rw [Nat.add_assoc, Nat.add_comm value, ← Nat.add_assoc, complement, Nat.add_comm]
    _ = value % modulus := by simp

theorem removes_verifier_term (modulus generator multiplier passwordExponent bob : Nat)
    (positive : 0 < modulus) :
    subtractMod (serverPublic modulus generator multiplier
      (powMod generator passwordExponent modulus) bob)
      (multiplier * powMod generator passwordExponent modulus) modulus =
      powMod generator bob modulus := by
  unfold serverPublic
  rw [subtraction_cancels _ _ _ positive]
  rw [powMod_eq, Nat.mod_mod]

theorem server_secret_exponent (modulus generator alice bob scrambling passwordExponent : Nat) :
    serverSecret modulus (powMod generator alice modulus)
      (powMod generator passwordExponent modulus) scrambling bob =
      powMod generator ((alice + scrambling * passwordExponent) * bob) modulus := by
  unfold serverSecret
  rw [nested_power, ← reduced_base, ← power_add, nested_power]
  rw [Nat.mul_comm passwordExponent scrambling]

theorem agreement (modulus generator multiplier alice bob scrambling passwordExponent : Nat)
    (positive : 0 < modulus) :
    clientSecret modulus generator multiplier
      (serverPublic modulus generator multiplier (powMod generator passwordExponent modulus) bob)
      alice scrambling passwordExponent =
    serverSecret modulus (powMod generator alice modulus)
      (powMod generator passwordExponent modulus) scrambling bob := by
  unfold clientSecret
  rw [removes_verifier_term _ _ _ _ _ positive, nested_power, server_secret_exponent,
    Nat.mul_comm bob]

/-- Hash/HMAC correctness follows from equal secrets; no collision assumption is used. -/
theorem proof_agreement (proof : Nat → Salt → Tag)
    (modulus generator multiplier alice bob scrambling passwordExponent : Nat)
    (salt : Salt) (positive : 0 < modulus) :
    proof (clientSecret modulus generator multiplier
      (serverPublic modulus generator multiplier (powMod generator passwordExponent modulus) bob)
      alice scrambling passwordExponent) salt =
    proof (serverSecret modulus (powMod generator alice modulus)
      (powMod generator passwordExponent modulus) scrambling bob) salt := by
  rw [agreement _ _ _ _ _ _ _ positive]

/-- Minimal unsigned big-endian bytes; zero is encoded by one zero byte. -/
def encodeInteger (value : Nat) : List Cryptopals.FixedXor.Byte :=
  if _h : value < 256 then [BitVec.ofNat 8 value]
  else encodeInteger (value / 256) ++ [BitVec.ofNat 8 value]
termination_by value
decreasing_by
  exact Nat.div_lt_self (by omega) (by decide)

def decodeInteger (bytes : List Cryptopals.FixedXor.Byte) : Nat :=
  bytes.foldl (fun value digit => 256 * value + digit.toNat) 0

theorem decodeInteger_append_digit (bytes : List Cryptopals.FixedXor.Byte)
    (digit : Cryptopals.FixedXor.Byte) :
    decodeInteger (bytes ++ [digit]) = 256 * decodeInteger bytes + digit.toNat := by
  simp [decodeInteger, List.foldl_append]

/-- The explicit byte route loses no information for any natural number. -/
theorem decode_encode_integer (value : Nat) :
    decodeInteger (encodeInteger value) = value := by
  induction value using Nat.strongRecOn with
  | ind value ih =>
    by_cases small : value < 256
    · simp [encodeInteger, small, decodeInteger, BitVec.toNat_ofNat, Nat.mod_eq_of_lt small]
    · rw [encodeInteger, dite_eq_right small, decodeInteger_append_digit]
      have lower : value / 256 < value :=
        Nat.div_lt_self (by omega) (by decide)
      rw [ih (value / 256) lower]
      simp only [BitVec.toNat_ofNat]
      omega

def encodeField (value : Nat) : List Cryptopals.FixedXor.Byte :=
  let bytes := encodeInteger value
  (List.range 4).map (fun index => BitVec.ofNat 8 (bytes.length >>> (8 * (3 - index)))) ++ bytes

def encodeFields (first second : Nat) : List Cryptopals.FixedXor.Byte :=
  encodeField first ++ encodeField second

def passwordExponent (salt passwordBytes : List Cryptopals.FixedXor.Byte) : Nat :=
  decodeInteger (Cryptopals.SHA256.hashBytes (salt ++ passwordBytes))
def scrambling (clientPublic serverValue : Nat) : Nat :=
  decodeInteger (Cryptopals.SHA256.hashBytes (encodeFields clientPublic serverValue))
def proofFor (secret : Nat) (salt : List Cryptopals.FixedXor.Byte) :
    List Cryptopals.FixedXor.Byte :=
  Cryptopals.SHA256.hmac (Cryptopals.SHA256.hashBytes (encodeInteger secret)) salt

/-- The concrete SHA-256/HMAC proof agrees for the actual serialized SRP transcript.
    This is an honest-party equality, independent of any collision-resistance claim. -/
theorem concrete_proof_agreement
    (modulus generator multiplier alice bob : Nat)
    (salt passwordBytes : List Cryptopals.FixedXor.Byte) (positive : 0 < modulus) :
    let x := passwordExponent salt passwordBytes
    let verifier := powMod generator x modulus
    let clientPublic := powMod generator alice modulus
    let serverValue := serverPublic modulus generator multiplier verifier bob
    let u := scrambling clientPublic serverValue
    proofFor (clientSecret modulus generator multiplier serverValue alice u x) salt =
      proofFor (serverSecret modulus clientPublic verifier u bob) salt := by
  exact proof_agreement proofFor modulus generator multiplier alice bob
    (scrambling (powMod generator alice modulus)
      (serverPublic modulus generator multiplier
        (powMod generator (passwordExponent salt passwordBytes) modulus) bob))
    (passwordExponent salt passwordBytes) salt positive

def verifyOnce [DecidableEq Tag] (used : Bool) (expected presented : Tag) : Bool × Bool :=
  (true, !used && decide (expected = presented))

theorem consumes_failed_attempt [DecidableEq Tag] (expected presented : Tag) :
    (verifyOnce false expected presented).1 = true := rfl

theorem rejects_replay [DecidableEq Tag] (expected presented : Tag) :
    (verifyOnce true expected presented).2 = false := by simp [verifyOnce]

theorem small_vector :
    clientSecret 37 2 3 (serverPublic 37 2 3 (powMod 2 7 37) 11) 5 13 7 = 26 := by
  decide +kernel

def run : IO Unit := IO.println s!"SRP model secret: {serverSecret 37 (powMod 2 5 37) (powMod 2 7 37) 13 11}"
end Cryptopals.SRP
