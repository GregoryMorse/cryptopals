import Solution1_1

namespace Cryptopals.HexToBase64

def base64Digit (char : Char) : Option Nat :=
  let code := char.toNat
  if 65 ≤ code ∧ code ≤ 90 then some (code - 65)
  else if 97 ≤ code ∧ code ≤ 122 then some (code - 97 + 26)
  else if 48 ≤ code ∧ code ≤ 57 then some (code - 48 + 52)
  else if code = 43 then some 62
  else if code = 47 then some 63
  else none

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem base64Digit_symbol_fin :
    ∀ index : Fin 64, base64Digit (symbol index.val) = some index.val := by decide

theorem base64Digit_symbol (index : Nat) (bound : index < 64) :
    base64Digit (symbol index) = some index :=
  base64Digit_symbol_fin ⟨index, bound⟩

set_option maxRecDepth 100000 in
set_option maxHeartbeats 0 in
theorem symbol_ne_padding_fin :
    ∀ index : Fin 64, symbol index.val ≠ '=' := by decide

theorem symbol_ne_padding (index : Nat) (bound : index < 64) :
    symbol index ≠ '=' := symbol_ne_padding_fin ⟨index, bound⟩

def decode64 : List Char → Option (List Nat)
  | [] => some []
  | a :: b :: c :: d :: rest => do
      let first ← base64Digit a
      let second ← base64Digit b
      if c = '=' then
        if d = '=' && rest.isEmpty && second % 16 = 0 then
          return [first * 4 + second / 16]
        else none
      else
        let third ← base64Digit c
        if d = '=' then
          if rest.isEmpty && third % 4 = 0 then
            return [first * 4 + second / 16,
              second % 16 * 16 + third / 4]
          else none
        else
          let fourth ← base64Digit d
          let tail ← decode64 rest
          let (x, y, z) := unpack first second third fourth
          return [x, y, z] ++ tail
  | _ => none

theorem decode64_encode_one (a : Nat) (ha : a < 256) :
    decode64 (encode64 [a]) = some [a] := by
  have h0 : a * 65536 / 262144 < 64 := by omega
  have h1 : a * 65536 / 4096 % 64 < 64 := by omega
  simp [encode64, decode64, sextets, pack, base64Digit_symbol _ h0,
    base64Digit_symbol _ h1]
  omega

theorem decode64_encode_two (a b : Nat) (ha : a < 256) (hb : b < 256) :
    decode64 (encode64 [a, b]) = some [a, b] := by
  have h0 : (a * 65536 + b * 256) / 262144 < 64 := by omega
  have h1 : (a * 65536 + b * 256) / 4096 % 64 < 64 := by omega
  have h2 : (a * 65536 + b * 256) / 64 % 64 < 64 := by omega
  simp [encode64, decode64, sextets, pack, base64Digit_symbol _ h0,
    base64Digit_symbol _ h1, base64Digit_symbol _ h2,
    symbol_ne_padding _ h2]
  omega

theorem decode64_encode_step (a b c : Nat) (rest : List Nat)
    (ha : a < 256) (hb : b < 256) (hc : c < 256)
    (ih : decode64 (encode64 rest) = some rest) :
    decode64 (encode64 (a :: b :: c :: rest)) = some (a :: b :: c :: rest) := by
  have h0 : (pack a b c) / 262144 < 64 := (sextet_bounds a b c ha hb hc).1
  have h1 : (pack a b c) / 4096 % 64 < 64 := (sextet_bounds a b c ha hb hc).2.1
  have h2 : (pack a b c) / 64 % 64 < 64 := (sextet_bounds a b c ha hb hc).2.2.1
  have h3 : (pack a b c) % 64 < 64 := (sextet_bounds a b c ha hb hc).2.2.2
  simp [encode64, decode64, sextets, base64Digit_symbol _ h0,
    base64Digit_symbol _ h1, base64Digit_symbol _ h2, base64Digit_symbol _ h3,
    symbol_ne_padding _ h2, symbol_ne_padding _ h3, ih]
  have h := block_inverse a b c ha hb hc
  simp only [sextets] at h
  rw [h]
  simp

theorem decode64_encode (xs : List Nat) (bounded : ∀ byte ∈ xs, byte < 256) :
    decode64 (encode64 xs) = some xs := by
  match xs with
  | [] => rfl
  | [a] =>
      exact decode64_encode_one a (bounded a (by simp))
  | [a, b] =>
      exact decode64_encode_two a b (bounded a (by simp)) (bounded b (by simp))
  | a :: b :: c :: rest =>
      have ha : a < 256 := bounded a (by simp)
      have hb : b < 256 := bounded b (by simp)
      have hc : c < 256 := bounded c (by simp)
      have tailBound : ∀ byte ∈ rest, byte < 256 := by
        intro byte h
        exact bounded byte (by simp [h])
      exact decode64_encode_step a b c rest ha hb hc (decode64_encode rest tailBound)

end Cryptopals.HexToBase64
