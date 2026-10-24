import FixedWidthRadixOrder63

set_option autoImplicit false
set_option maxRecDepth 10000

/-! Exact 32-digit lowercase hexadecimal coefficient keys and ordinal order.
The manual renderer is used in the proof; no native formatter is trusted. -/
namespace Cryptopals.PolynomialHexOrder63

open FixedWidthRadixOrder63

abbrev Word := GF128Bit.Word

def hexChar (digit : Nat) : Char := "0123456789abcdef".toList.getD digit '?'

private theorem alphabet_finite : ∀ left right : Fin 16,
    (hexChar left.val = hexChar right.val ↔ left.val = right.val) ∧
      ((hexChar left.val).toNat < (hexChar right.val).toNat ↔ left.val < right.val) := by decide +kernel

theorem hex_char_eq (left right : Nat) (leftBound : left < 16) (rightBound : right < 16) :
    hexChar left = hexChar right ↔ left = right := (alphabet_finite ⟨left, leftBound⟩ ⟨right, rightBound⟩).1

theorem hex_char_lt (left right : Nat) (leftBound : left < 16) (rightBound : right < 16) :
    (hexChar left).toNat < (hexChar right).toNat ↔ left < right := (alphabet_finite ⟨left, leftBound⟩ ⟨right, rightBound⟩).2

def wordDigits (word : Word) : List Nat := digits 16 32 word.toNat
def hexValues (words : List Word) : List Nat := words.flatMap wordDigits
def hexKey (words : List Word) : List Char := (hexValues words).map hexChar

theorem word_bound (word : Word) : word.toNat < 16 ^ 32 := by
  have power : 16 ^ 32 = 2 ^ 128 := by norm_num
  rw [power]
  exact word.isLt

theorem word_digits_length (word : Word) : (wordDigits word).length = 32 := digits_length _ _ _

theorem word_digits_bound (word : Word) : ∀ digit ∈ wordDigits word, digit < 16 :=
  digits_bound 16 32 word.toNat (by decide) (word_bound word)

theorem word_digits_code (word : Word) : code 16 (wordDigits word) = word.toNat :=
  digits_code 16 32 word.toNat (by decide) (word_bound word)

theorem hex_values_length (words : List Word) : (hexValues words).length = 32 * words.length := by
  induction words with
  | nil => rfl
  | cons word rest ih =>
    simp only [hexValues, List.flatMap_cons, List.length_append, word_digits_length, List.length_cons] at *
    omega

theorem hex_key_length (words : List Word) : (hexKey words).length = 32 * words.length := by
  rw [hexKey, List.length_map, hex_values_length]

theorem hex_values_bound (words : List Word) : ∀ digit ∈ hexValues words, digit < 16 := by
  intro digit member
  obtain ⟨word, _, digitMember⟩ := List.mem_flatMap.mp member
  exact word_digits_bound word digit digitMember

theorem hex_values_code (words : List Word) : code 16 (hexValues words) = code (2 ^ 128) (words.map BitVec.toNat) := by
  induction words with
  | nil => rfl
  | cons word rest ih =>
    rw [hexValues, List.flatMap_cons, code_append, word_digits_code]
    change word.toNat * 16 ^ (hexValues rest).length + code 16 (hexValues rest) = _
    rw [hex_values_length, ih, List.map_cons, code, List.length_map]
    congr 2
    rw [pow_mul]
    norm_num

theorem alphabet_lex (left right : List Nat) (leftBound : ∀ digit ∈ left, digit < 16)
    (rightBound : ∀ digit ∈ right, digit < 16) :
    List.Lex (fun a b : Char => a.toNat < b.toNat) (left.map hexChar) (right.map hexChar) ↔ List.Lex (· < ·) left right := by
  induction left generalizing right with
  | nil => cases right <;> simp
  | cons head rest ih =>
    cases right with
    | nil => simp
    | cons other tail =>
      have leftHead := leftBound head List.mem_cons_self
      have rightHead := rightBound other List.mem_cons_self
      have leftTail := fun digit member => leftBound digit (List.mem_cons_of_mem head member)
      have rightTail := fun digit member => rightBound digit (List.mem_cons_of_mem other member)
      rw [List.map_cons, List.map_cons, List.cons_lex_cons_iff, List.cons_lex_cons_iff,
        hex_char_eq head other leftHead rightHead, hex_char_lt head other leftHead rightHead, ih tail leftTail rightTail]

theorem hex_lex_iff_numeric (left right : List Word) (sameLength : left.length = right.length) :
    List.Lex (fun a b : Char => a.toNat < b.toNat) (hexKey left) (hexKey right) ↔
      List.Lex (· < ·) (left.map BitVec.toNat) (right.map BitVec.toNat) := by
  rw [hexKey, hexKey, alphabet_lex _ _ (hex_values_bound left) (hex_values_bound right)]
  rw [← code_lex_iff 16 _ _ (by rw [hex_values_length, hex_values_length, sameLength])
    (hex_values_bound left) (hex_values_bound right), hex_values_code, hex_values_code]
  exact code_lex_iff _ _ _ (by simpa only [List.length_map] using sameLength)
    (by intro digit member; obtain ⟨word, _, rfl⟩ := List.mem_map.mp member; exact word.isLt)
    (by intro digit member; obtain ⟨word, _, rfl⟩ := List.mem_map.mp member; exact word.isLt)

def numericKey (words : List Word) : List Nat := words.length :: words.map BitVec.toNat
def ordinalKey (words : List Word) : List Nat := words.length :: (hexKey words).map Char.toNat
def pythonKey (words : List Word) : List Nat := (words.length - 1) :: words.map BitVec.toNat

theorem ordinal_map_lex (left right : List Char) :
    List.Lex (· < ·) (left.map Char.toNat) (right.map Char.toNat) ↔ List.Lex (fun a b : Char => a.toNat < b.toNat) left right := by
  induction left generalizing right with
  | nil => cases right <;> simp
  | cons head rest ih =>
    cases right with
    | nil => simp
    | cons other tail =>
      simp only [List.map_cons, List.cons_lex_cons_iff, Char.toNat_inj, ih]

theorem numeric_ordinal_lt (left right : List Word) : numericKey left < numericKey right ↔ ordinalKey left < ordinalKey right := by
  simp only [numericKey, ordinalKey, ← List.lex_lt, List.cons_lex_cons_iff]
  constructor
  · rintro (smaller | ⟨same, tail⟩)
    · exact Or.inl smaller
    · exact Or.inr ⟨same, (ordinal_map_lex _ _).mpr ((hex_lex_iff_numeric left right same).mpr tail)⟩
  · rintro (smaller | ⟨same, tail⟩)
    · exact Or.inl smaller
    · exact Or.inr ⟨same, (hex_lex_iff_numeric left right same).mp ((ordinal_map_lex _ _).mp tail)⟩

theorem numeric_ordinal_le (left right : List Word) : numericKey left ≤ numericKey right ↔ ordinalKey left ≤ ordinalKey right := by
  simpa only [not_lt] using not_congr (numeric_ordinal_lt right left)

theorem python_numeric_lt (left right : List Word) (leftNonempty : left ≠ []) (rightNonempty : right ≠ []) :
    pythonKey left < pythonKey right ↔ numericKey left < numericKey right := by
  have leftLength := List.length_pos_iff.mpr leftNonempty
  have rightLength := List.length_pos_iff.mpr rightNonempty
  have smaller : left.length - 1 < right.length - 1 ↔ left.length < right.length := by omega
  have same : left.length - 1 = right.length - 1 ↔ left.length = right.length := by omega
  simp only [pythonKey, numericKey, ← List.lex_lt, List.cons_lex_cons_iff, smaller, same]

end Cryptopals.PolynomialHexOrder63
