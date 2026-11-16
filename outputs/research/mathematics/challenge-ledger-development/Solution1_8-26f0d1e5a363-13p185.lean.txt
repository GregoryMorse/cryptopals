import Solution1_7

namespace Cryptopals.DetectECB
open Cryptopals.FixedXor Cryptopals.ECB

-- Count unordered equal-block pairs, including nonadjacent occurrences.
def collisionPairs [BEq A] : List A → Nat
  | [] => 0
  | first :: rest => rest.count first + collisionPairs rest

theorem collisionPairs_zero_iff_nodup [BEq A] [LawfulBEq A] (blocks : List A) :
    collisionPairs blocks = 0 ↔ blocks.Nodup := by
  induction blocks with
  | nil => simp [collisionPairs]
  | cons first rest ih =>
      simp [collisionPairs, List.count_eq_zero, List.nodup_cons, ih]

theorem detects_exactly_repetition [BEq A] [LawfulBEq A] (blocks : List A) :
    0 < collisionPairs blocks ↔ ¬blocks.Nodup := by
  rw [← collisionPairs_zero_iff_nodup]
  omega

theorem count_map_injective [BEq A] [LawfulBEq A] [BEq B] [LawfulBEq B]
    (f : A → B) (injective : ∀ a b, f a = f b → a = b) (blocks : List A) (value : A) :
    (blocks.map f).count (f value) = blocks.count value := by
  induction blocks with
  | nil => simp
  | cons first rest ih =>
      by_cases equal : first = value
      · subst first
        simp [ih]
      · have mapped : f first ≠ f value := fun h => equal (injective first value h)
        simp [List.count_cons_of_ne equal, List.count_cons_of_ne mapped, ih]

theorem collisionPairs_map_injective [BEq A] [LawfulBEq A] [BEq B] [LawfulBEq B]
    (f : A → B) (injective : ∀ a b, f a = f b → a = b) (blocks : List A) :
    collisionPairs (blocks.map f) = collisionPairs blocks := by
  induction blocks with
  | nil => rfl
  | cons first rest ih =>
      simp [collisionPairs, count_map_injective f injective, ih]

theorem aes_ecb_preserves_collision_pairs (key : Block) (plaintext : List Block) :
    collisionPairs (encrypt key plaintext) = collisionPairs plaintext :=
  collisionPairs_map_injective _ (Cryptopals.AES128.encrypt_injective key) plaintext

def blocks16 (data : List Byte) : List Block :=
  (List.range (data.length / 16)).map fun block =>
    Vector.ofFn fun i => data.getD (16 * block + i.val) 0

def analyze (data : List Byte) : Option Nat :=
  if data.length % 16 = 0 then some (collisionPairs (blocks16 data)) else none

theorem rejects_partial_block (data : List Byte) (bad : data.length % 16 ≠ 0) :
    analyze data = none := by simp [analyze, bad]

def winningHex :=
  "d880619740a8a19b7840a8a31c810a3d08649af70dc06f4fd5d2d69c744cd283e2dd052f6b641dbf9d11b0348542bb5708649af70dc06f4fd5d2d69c744cd2839475c9dfdbc1d46597949d9c7e82bf5a08649af70dc06f4fd5d2d69c744cd28397a93eab8d6aecd566489154789a6b0308649af70dc06f4fd5d2d69c744cd283d403180c98c8f6db1f2a3f9c4040deb0ab51b29933f2c123c58386b06fba186a"

set_option maxRecDepth 100000 in
theorem challenge8_collision_count :
    analyze ((decode winningHex).getD []) = some 6 := by decide +kernel

-- Distinct plaintext blocks can produce no collisions even under ECB.
-- This detector proves repetition, not universal mode identification.
-- video:program-entry:start
def run : IO Unit := do
  match analyze ((decode winningHex).getD []) with
  | some answer =>
      unless answer == 6 do
        throw (IO.userError "Challenge 8 winning-ciphertext example failed")
      IO.println s!"Equal block pairs: {answer}"
  | none => throw (IO.userError "Incomplete ECB blocks")
-- video:program-entry:end

end Cryptopals.DetectECB
