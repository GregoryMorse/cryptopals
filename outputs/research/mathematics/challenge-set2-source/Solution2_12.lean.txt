import Solution1_3
import Solution1_7

namespace Cryptopals.SuffixAttack
open Cryptopals.FixedXor Cryptopals.SingleByteXor
abbrev Block := Cryptopals.AES128.State
abbrev Context := Vector Byte 15

def candidate (context : Context) (last : Byte) : Block :=
  Vector.ofFn fun index => if h : index.val < 15 then context[index.val] else last

theorem candidate_injective (context : Context) (a b : Byte)
    (equal : candidate context a = candidate context b) : a = b := by
  have last := congrArg (fun block : Block => block[15]) equal
  simpa [candidate] using last

def lookup (query : Block → Block) (context : Context) (target : Block) : List Byte → Option Byte
  | [] => none
  | value :: rest =>
      if query (candidate context value) = target then some value else lookup query context target rest

theorem lookup_recovers (query : Block → Block)
    (injective : ∀ a b, query a = query b → a = b)
    (context : Context) (secret : Byte) (dictionary : List Byte)
    (member : secret ∈ dictionary) :
    lookup query context (query (candidate context secret)) dictionary = some secret := by
  induction dictionary with
  | nil => simp at member
  | cons first rest ih =>
      by_cases same : first = secret
      · subst first
        simp [lookup]
      · have unequal : query (candidate context first) ≠ query (candidate context secret) := by
          intro equal
          exact same (candidate_injective context first secret (injective _ _ equal))
        have later : secret ∈ rest := (List.mem_cons.mp member).resolve_left (Ne.symm same)
        simp [lookup, unequal, ih later]

def recoverByte (query : Block → Block) (context : Context) (target : Block) : Option Byte :=
  lookup query context target keys

theorem aes_recovers_every_byte (key : Block) (context : Context) (secret : Byte) :
    recoverByte (Cryptopals.AES128.encrypt key) context
      (Cryptopals.AES128.encrypt key (candidate context secret)) = some secret :=
  lookup_recovers _ (Cryptopals.AES128.encrypt_injective key) context secret keys (all_keys secret)

theorem batched_ecb_dictionary (key : Block) (dictionary suffix : List Block) :
    (Cryptopals.ECB.encrypt key (dictionary ++ suffix)).take dictionary.length =
      Cryptopals.ECB.encrypt key dictionary := by
  simp only [Cryptopals.ECB.encrypt, List.map_append]
  have length : (dictionary.map (Cryptopals.AES128.encrypt key)).length = dictionary.length := by simp
  rw [← length]
  exact List.take_append_length

def paddedLength (length : Nat) : Nat := length + (16 - length % 16)

theorem length_growth (length : Nat) :
    paddedLength (length + (16 - length % 16)) = paddedLength length + 16 := by
  unfold paddedLength
  omega

theorem no_earlier_growth (length count : Nat) (before : count < 16 - length % 16) :
    paddedLength (length + count) = paddedLength length := by
  unfold paddedLength
  omega

theorem suffix_length_exact (length : Nat) :
    paddedLength length - (16 - length % 16) = length := by
  unfold paddedLength
  omega

-- The attacker computes this window from its already recovered prefix.
def contextFromPrefix (known : List Byte) : Context :=
  let filled := List.replicate (15 - known.length % 16) 0x41 ++ known
  Vector.ofFn fun index => filled.getD (16 * (known.length / 16) + index.val) 0

-- The selected block of the actual chosen input followed by the unknown suffix.
-- This connects the modeled dictionary target to the whole-message oracle bytes.
def actualTargetBlock (known rest : List Byte) : Block :=
  let input := List.replicate (15 - known.length % 16) 0x41 ++ known
  Vector.ofFn fun index => (input ++ rest).getD (16 * (known.length / 16) + index.val) 0

theorem actual_target_block (known : List Byte) (first : Byte) (rest : List Byte) :
    actualTargetBlock known (first :: rest) = candidate (contextFromPrefix known) first := by
  apply Vector.ext
  intro index hindex
  have prefixLength :
      (List.replicate (15 - known.length % 16) 0x41 ++ known).length =
        16 * (known.length / 16) + 15 := by
    simp only [List.length_append, List.length_replicate]
    omega
  by_cases h : index < 15
  · have inside : 16 * (known.length / 16) + index <
        (List.replicate (15 - known.length % 16) 0x41 ++ known).length := by omega
    simp [actualTargetBlock, candidate, contextFromPrefix, h]
    have keep := List.getElem?_append_left
      (l₁ := List.replicate (15 - known.length % 16) 0x41 ++ known)
      (l₂ := first :: rest) inside
    rw [← List.append_assoc]
    exact congrArg (fun x : Option Byte => x.getD 0) keep
  · have last : index = 15 := by omega
    subst last
    simp [actualTargetBlock, candidate, contextFromPrefix, h]
    have next := List.getElem?_append_right
      (l₁ := List.replicate (15 - known.length % 16) 0x41 ++ known)
      (l₂ := first :: rest) (Nat.le_of_eq prefixLength)
    simp only [prefixLength, Nat.sub_self, List.getElem?_cons_zero] at next
    rw [← List.append_assoc]
    exact congrArg (fun x : Option Byte => x.getD 0) next

-- This is the service's target-block view, not an input supplied to the attacker.
def targetOracle (key : Block) (context : List Byte → Context) (secret : List Byte)
    (position : Nat) : Block :=
  Cryptopals.AES128.encrypt key
    (candidate (context (secret.take position)) (secret.getD position 0))

def recoverSteps (query : Block → Block) (context : List Byte → Context)
    (target : Nat → Block) : Nat → List Byte → Option (List Byte)
  | 0, known => some known
  | remaining + 1, known => do
      let byte ← recoverByte query (context known) (target known.length)
      recoverSteps query context target remaining (known ++ [byte])

theorem target_after_prefix (key : Block) (context : List Byte → Context)
    (known : List Byte) (first : Byte) (rest : List Byte) :
    targetOracle key context (known ++ first :: rest) known.length =
      Cryptopals.AES128.encrypt key (candidate (context known) first) := by
  unfold targetOracle
  rw [List.take_append_length, List.getD_eq_getElem?_getD,
    List.getElem?_append_right (Nat.le_refl _), Nat.sub_self, List.getElem?_cons_zero]
  rfl

theorem actual_target_matches_oracle (key : Block) (known : List Byte)
    (first : Byte) (rest : List Byte) :
    Cryptopals.AES128.encrypt key (actualTargetBlock known (first :: rest)) =
      targetOracle key contextFromPrefix (known ++ first :: rest) known.length := by
  rw [actual_target_block, target_after_prefix]

theorem recovery_preserves_prefix (key : Block) (context : List Byte → Context)
    (known rest : List Byte) :
    recoverSteps (Cryptopals.AES128.encrypt key) context
      (targetOracle key context (known ++ rest)) rest.length known = some (known ++ rest) := by
  induction rest generalizing known with
  | nil => simp [recoverSteps]
  | cons first rest ih =>
      change (recoverByte (Cryptopals.AES128.encrypt key) (context known)
        (targetOracle key context (known ++ first :: rest) known.length)).bind
          (fun byte => recoverSteps (Cryptopals.AES128.encrypt key) context
            (targetOracle key context (known ++ first :: rest)) rest.length (known ++ [byte])) =
              some (known ++ first :: rest)
      rw [target_after_prefix, aes_recovers_every_byte]
      simp only [Option.bind_some]
      simpa [List.append_assoc] using ih (known ++ [first])

theorem complete_suffix_recovery (key : Block) (secret : List Byte) :
    recoverSteps (Cryptopals.AES128.encrypt key) contextFromPrefix
      (targetOracle key contextFromPrefix secret) secret.length [] = some secret := by
  simpa using recovery_preserves_prefix key contextFromPrefix [] secret

def run : IO Unit := do
  let context : Context := Vector.replicate 15 0x41
  let key := Cryptopals.AES128.nistKey
  let target := Cryptopals.AES128.encrypt key (candidate context 0xff)
  match recoverByte (Cryptopals.AES128.encrypt key) context target with
  | some byte => IO.println s!"Recovered byte: {encode [byte]}"
  | none => throw (IO.userError "ECB dictionary model example failed")

end Cryptopals.SuffixAttack
