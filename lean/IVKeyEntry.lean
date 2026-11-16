import Solution4_27
import Solution3_17

/-! Two finite observations, rather than an assumed successful observation.
The client accepts ciphertext blocks and a leak callback; it has no key input.
The contract describes a padding-first validator exposing its plaintext on
non-ASCII input. Soundness covers any leaked pair; completeness is needed
only when a retained byte in the third block has its high bit set. -/
namespace Cryptopals.IVKeyEntry
open FixedXor CBC

abbrev Leak := List Block → Option (Block × Block)
def zero : Block := Vector.replicate 16 0
def high : Block := Vector.ofFn fun i => if i.val = 0 then 0x80 else 0

def query (first tail₁ tail₂ delta : Block) : List Block := [first, delta, first, tail₁, tail₂]
def pair (key : Block) (ciphertext : List Block) : Block × Block :=
  ((CBC.decrypt key key ciphertext).getD 0 zero, (CBC.decrypt key key ciphertext).getD 2 zero)
def finalBlock (key : Block) (ciphertext : List Block) : Block :=
  (CBC.decrypt key key ciphertext).getD 4 zero

def Honest (oracle : Leak) (key : Block) : Prop :=
  (∀ ciphertext answer, oracle ciphertext = some answer → answer = pair key ciphertext) ∧
  (∀ first tail₁ tail₂ delta,
    PaddingOracle.validSuffix (finalBlock key (query first tail₁ tail₂ delta)) →
    (pair key (query first tail₁ tail₂ delta)).2[0].toNat ≥ 128 →
    ∃ answer, oracle (query first tail₁ tail₂ delta) = some answer)

def recover (oracle : Leak) (first tail₁ tail₂ : Block) : Option Block :=
  match oracle (query first tail₁ tail₂ zero) with
  | some answer => some (IVKey.recovered answer.1 answer.2 zero)
  | none => (oracle (query first tail₁ tail₂ high)).map
      (fun answer => IVKey.recovered answer.1 answer.2 high)

def queries (oracle : Leak) (first tail₁ tail₂ : Block) : Nat :=
  match oracle (query first tail₁ tail₂ zero) with
  | some _ => 1
  | none => 2

theorem at_most_two_queries (oracle : Leak) (first tail₁ tail₂ : Block) :
    queries oracle first tail₁ tail₂ ≤ 2 := by
  unfold queries
  split <;> decide

theorem pair_recovers (key first tail₁ tail₂ delta : Block) :
    IVKey.recovered (pair key (query first tail₁ tail₂ delta)).1
      (pair key (query first tail₁ tail₂ delta)).2 delta = key := by
  exact IVKey.forged_cbc_recovers key first delta tail₁ tail₂

theorem final_block_independent (key first tail₁ tail₂ delta : Block) :
    finalBlock key (query first tail₁ tail₂ delta) =
      xorBlock (AES128.decrypt key tail₂) tail₁ := by
  rfl

theorem original_padding_preserved (key iv first second third tail₁ tail₂ delta : Block) :
    finalBlock key (query first tail₁ tail₂ delta) =
      (CBC.decrypt key iv [first, second, third, tail₁, tail₂]).getD 4 zero := by
  exact IVKey.final_plaintext_preserved key iv first second third tail₁ tail₂ delta

theorem first_three_survive_unpadding (a b c d e : Block) (padding : Nat) (valid : padding ≤ 16) :
    ((a.toList ++ b.toList ++ c.toList ++ d.toList ++ e.toList).take (80 - padding)).take 48 =
      a.toList ++ b.toList ++ c.toList := by
  have before : 48 ≤ 80 - padding := by omega
  have len : (a.toList ++ b.toList ++ c.toList).length = 48 := by simp
  rw [List.take_take, Nat.min_eq_left before]
  change (((a.toList ++ b.toList ++ c.toList) ++ d.toList) ++ e.toList).take 48 = _
  rw [List.append_assoc, ← len, List.take_append_length]

theorem third_high_bit_forced (key first tail₁ tail₂ : Block) :
    (pair key (query first tail₁ tail₂ zero)).2[0].toNat ≥ 128 ∨
    (pair key (query first tail₁ tail₂ high)).2[0].toNat ≥ 128 := by
  simpa [pair, query, CBC.decrypt, CBC.xorBlock, zero, high] using
    IVKey.high_bit_flip_forces_error (AES128.decrypt key first)[0]

theorem complete_two_query_recovery (oracle : Leak) (key first tail₁ tail₂ : Block)
    (honest : Honest oracle key)
    (padding : PaddingOracle.validSuffix (xorBlock (AES128.decrypt key tail₂) tail₁)) :
    recover oracle first tail₁ tail₂ = some key := by
  have valid (delta : Block) : PaddingOracle.validSuffix (finalBlock key (query first tail₁ tail₂ delta)) := by
    rw [final_block_independent]
    exact padding
  cases seen : oracle (query first tail₁ tail₂ zero) with
  | some answer =>
    have sound := honest.1 _ _ seen
    simp only [recover, seen]
    rw [sound, pair_recovers]
  | none =>
    have highbit : (pair key (query first tail₁ tail₂ high)).2[0].toNat ≥ 128 := by
      rcases third_high_bit_forced key first tail₁ tail₂ with low | highbit
      · obtain ⟨answer, observedZero⟩ := honest.2 first tail₁ tail₂ zero (valid zero) low
        rw [seen] at observedZero
        contradiction
      · exact highbit
    obtain ⟨answer, observed⟩ := honest.2 first tail₁ tail₂ high (valid high) highbit
    have sound := honest.1 _ _ observed
    simp only [recover, seen, observed, Option.map_some]
    rw [sound, pair_recovers]

end Cryptopals.IVKeyEntry
