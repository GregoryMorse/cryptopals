import Solution2_16
import Solution2_12

/-! One-block PKCS#7 predicate, confirmation of padding 01, and byte recovery.
The complete runtime attack additionally chains these steps over every block. -/
namespace Cryptopals.PaddingOracle
open Cryptopals.FixedXor
abbrev Block := Cryptopals.AES128.State

def validSuffix (block : Block) : Prop :=
  let count := block[15].toNat
  0 < count ∧ count ≤ 16 ∧
    ∀ index : Fin 16, 16 - count ≤ index.val → block[index.val] = block[15]

def flipPenultimate (block : Block) : Block := block.set 14 (block[14] ^^^ 1)

theorem flip_keeps_last (block : Block) : (flipPenultimate block)[15] = block[15] := by
  simp [flipPenultimate]

theorem xor_one_ne (value : Byte) : value ^^^ 1 ≠ value := by
  intro same
  have impossible := congrArg (fun word => value ^^^ word) same
  simp [← BitVec.xor_assoc] at impossible

theorem longer_padding_rejected_after_flip (block : Block)
    (valid : validSuffix block) (longer : 2 ≤ block[15].toNat) :
    ¬ validSuffix (flipPenultimate block) := by
  intro after
  have before : block[14] = block[15] := valid.2.2 ⟨14, by decide⟩ (by change 16 - block[15].toNat ≤ 14; omega)
  have changed : block[14] ^^^ 1 = block[15] := by
    have at14 := after.2.2 ⟨14, by decide⟩
    have inside : 16 - (flipPenultimate block)[15].toNat ≤ 14 := by
      rw [flip_keeps_last]
      omega
    simpa [flipPenultimate] using at14 inside
  rw [before] at changed
  exact xor_one_ne _ changed

theorem one_byte_padding_valid (block : Block) (last : block[15].toNat = 1) :
    validSuffix block := by
  simp only [validSuffix, last]
  refine ⟨by decide, by decide, ?_⟩
  intro index inside
  have position : index.val = 15 := by omega
  simp [position]

theorem confirmation_iff_one (block : Block) :
    (validSuffix block ∧ validSuffix (flipPenultimate block)) ↔ block[15].toNat = 1 := by
  constructor
  · intro confirmed
    have positive := confirmed.1.1
    by_cases short : block[15].toNat ≤ 1
    · omega
    · exact False.elim (longer_padding_rejected_after_flip block confirmed.1 (by omega) confirmed.2)
  · intro last
    refine ⟨one_byte_padding_valid block last, one_byte_padding_valid _ ?_⟩
    simpa only [flip_keeps_last] using last

def guesses (intermediate padding : Byte) : List Byte :=
  Cryptopals.SingleByteXor.keys.filter fun guess => decide (intermediate ^^^ guess = padding)

theorem matching_guess_iff (intermediate padding guess : Byte) :
    guess ∈ guesses intermediate padding ↔ guess = intermediate ^^^ padding := by
  simp only [guesses, List.mem_filter, Cryptopals.SingleByteXor.all_keys,
    true_and, decide_eq_true_eq]
  constructor
  · intro same
    have inverse := congrArg (fun word => intermediate ^^^ word) same
    simpa [← BitVec.xor_assoc] using inverse
  · intro same
    subst guess
    simp [← BitVec.xor_assoc]

theorem correct_guess_searched (intermediate padding : Byte) :
    intermediate ^^^ padding ∈ guesses intermediate padding :=
  (matching_guess_iff _ _ _).mpr rfl

theorem recovered_intermediate (intermediate padding : Byte) :
    (intermediate ^^^ padding) ^^^ padding = intermediate := xor_twice _ _

theorem recovered_cbc_plaintext (key previous ciphertext : Block) :
    Cryptopals.CBC.xorBlock (Cryptopals.AES128.decrypt key ciphertext) previous =
      Cryptopals.BitflipAttack.decryptBlock key previous ciphertext := rfl

def paddingByte (position : Fin 16) : Byte := BitVec.ofNat 8 (16 - position.val)

def preparedBlock (intermediate : Block) (position : Fin 16) (guess : Byte) : Block :=
  Vector.ofFn fun index =>
    if index.val < position.val then intermediate[index.val]
    else if index.val = position.val then intermediate[index.val] ^^^ guess
    else paddingByte position

theorem paddingByte_toNat (position : Fin 16) :
    (paddingByte position).toNat = 16 - position.val := by
  simp [paddingByte, BitVec.toNat_ofNat]
  omega

theorem prepared_last (intermediate : Block) (position : Fin 16) (guess : Byte)
    (earlier : position.val < 15) :
    (preparedBlock intermediate position guess)[15] = paddingByte position := by
  have notLess : ¬(15 < position.val) := by omega
  have notEqual : 15 ≠ position.val := by omega
  simp [preparedBlock, notLess, notEqual]

theorem valid_prepared_iff (intermediate : Block) (position : Fin 16) (guess : Byte)
    (earlier : position.val < 15) :
    validSuffix (preparedBlock intermediate position guess) ↔
      intermediate[position.val] ^^^ guess = paddingByte position := by
  have last := prepared_last intermediate position guess earlier
  constructor
  · intro valid
    have atPosition := valid.2.2 position
    have inside : 16 - (preparedBlock intermediate position guess)[15].toNat ≤ position.val := by
      rw [last, paddingByte_toNat]
      omega
    have same := atPosition inside
    rw [last] at same
    simpa [preparedBlock] using same
  · intro same
    unfold validSuffix
    rw [last, paddingByte_toNat]
    refine ⟨by omega, by omega, ?_⟩
    intro index inside
    have range : position.val ≤ index.val := by omega
    by_cases equal : index.val = position.val
    · have sameIndex : index = position := Fin.ext equal
      subst index
      simpa [preparedBlock] using same
    · have later : position.val < index.val := by omega
      have notEarlier : ¬(index.val < position.val) := by omega
      simp [preparedBlock, notEarlier, equal]

def queryProbe (known : Block) (position : Fin 16) (guess : Byte) : Block :=
  Vector.ofFn fun index =>
    if index.val < position.val then 0
    else if index.val = position.val then guess
    else known[index.val] ^^^ paddingByte position

theorem query_plaintext (intermediate known : Block) (position : Fin 16) (guess : Byte)
    (correctSuffix : ∀ index : Fin 16, position.val < index.val →
      known[index.val] = intermediate[index.val]) :
    Cryptopals.CBC.xorBlock intermediate (queryProbe known position guess) =
      preparedBlock intermediate position guess := by
  apply Vector.ext
  intro index bound
  simp only [Cryptopals.CBC.xorBlock, queryProbe, preparedBlock,
    Vector.getElem_zipWith, Vector.getElem_ofFn]
  by_cases before : index < position.val
  · simp [before]
  · by_cases atPosition : index = position.val
    · simp [atPosition]
    · have later : position.val < index := by omega
      have matching := correctSuffix ⟨index, bound⟩ later
      simp [before, atPosition, matching, ← BitVec.xor_assoc]

theorem valid_query_iff (intermediate known : Block) (position : Fin 16) (guess : Byte)
    (earlier : position.val < 15)
    (correctSuffix : ∀ index : Fin 16, position.val < index.val →
      known[index.val] = intermediate[index.val]) :
    validSuffix (Cryptopals.CBC.xorBlock intermediate (queryProbe known position guess)) ↔
      guess = intermediate[position.val] ^^^ paddingByte position := by
  rw [query_plaintext intermediate known position guess correctSuffix]
  rw [valid_prepared_iff intermediate position guess earlier]
  constructor
  · intro same
    have inverse := congrArg (fun word => intermediate[position.val] ^^^ word) same
    simpa [← BitVec.xor_assoc] using inverse
  · intro same
    rw [same]
    simp [← BitVec.xor_assoc]


theorem confirmed_last_query_iff (intermediate known : Block) (guess : Byte) :
    let position : Fin 16 := ⟨15, by decide⟩
    let plaintext := Cryptopals.CBC.xorBlock intermediate (queryProbe known position guess)
    (validSuffix plaintext ∧ validSuffix (flipPenultimate plaintext)) ↔
      guess = intermediate[15] ^^^ 1 := by
  let position : Fin 16 := ⟨15, by decide⟩
  have correctSuffix : ∀ index : Fin 16, position.val < index.val →
      known[index.val] = intermediate[index.val] := by
    intro index impossible
    change 15 < index.val at impossible
    omega
  simp only
  rw [query_plaintext intermediate known position guess correctSuffix]
  rw [confirmation_iff_one]
  have last : (preparedBlock intermediate position guess)[15] =
      intermediate[15] ^^^ guess := by simp [preparedBlock, position]
  rw [last]
  constructor
  · intro count
    have word : intermediate[15] ^^^ guess = (1 : Byte) := by
      apply BitVec.eq_of_toNat_eq
      simpa using count
    have inverse := congrArg (fun value => intermediate[15] ^^^ value) word
    simpa [← BitVec.xor_assoc] using inverse
  · intro same
    rw [same]
    simp [← BitVec.xor_assoc]


def firstAccepted (accepts : Byte → Bool) : List Byte → Option Byte
  | [] => none
  | guess :: rest =>
      if accepts guess then some guess else firstAccepted accepts rest

theorem firstAccepted_unique (accepts : Byte → Bool) (correct : Byte)
    (unique : ∀ guess, accepts guess = true ↔ guess = correct)
    (candidates : List Byte) (member : correct ∈ candidates) :
    firstAccepted accepts candidates = some correct := by
  induction candidates with
  | nil => simp at member
  | cons first rest ih =>
      by_cases same : first = correct
      · subst first
        simp [firstAccepted, (unique correct).2 rfl]
      · have rejected : accepts first = false := by
          cases answer : accepts first with
          | false => rfl
          | true => exact False.elim (same ((unique first).1 answer))
        have later : correct ∈ rest := (List.mem_cons.mp member).resolve_left (Ne.symm same)
        simp [firstAccepted, rejected, ih later]

noncomputable def oracleAccept (intermediate known : Block) (position : Fin 16) (guess : Byte) : Bool := by
  classical
  let plaintext := Cryptopals.CBC.xorBlock intermediate (queryProbe known position guess)
  exact decide (if position.val = 15 then
    validSuffix plaintext ∧ validSuffix (flipPenultimate plaintext)
    else validSuffix plaintext)

theorem oracle_accept_iff (intermediate known : Block) (position : Fin 16) (guess : Byte)
    (correctSuffix : ∀ index : Fin 16, position.val < index.val →
      known[index.val] = intermediate[index.val]) :
    oracleAccept intermediate known position guess = true ↔
      guess = intermediate[position.val] ^^^ paddingByte position := by
  by_cases last : position.val = 15
  · have positionEq : position = ⟨15, by decide⟩ := Fin.ext last
    subst position
    simpa [oracleAccept, paddingByte] using confirmed_last_query_iff intermediate known guess
  · have earlier : position.val < 15 := by omega
    simpa [oracleAccept, last] using
      valid_query_iff intermediate known position guess earlier correctSuffix

theorem oracle_search_recovers_guess (intermediate known : Block) (position : Fin 16)
    (correctSuffix : ∀ index : Fin 16, position.val < index.val →
      known[index.val] = intermediate[index.val]) :
    firstAccepted (oracleAccept intermediate known position)
      Cryptopals.SingleByteXor.keys =
        some (intermediate[position.val] ^^^ paddingByte position) := by
  apply firstAccepted_unique
  · intro guess
    exact oracle_accept_iff intermediate known position guess correctSuffix
  · exact Cryptopals.SingleByteXor.all_keys _


noncomputable def recoverOne (intermediate known : Block) (position : Fin 16) :
    Option Block := do
  let guess ← firstAccepted (oracleAccept intermediate known position)
    Cryptopals.SingleByteXor.keys
  some (known.set position.val (guess ^^^ paddingByte position) position.isLt)

theorem recover_one_exact (intermediate known : Block) (position : Fin 16)
    (correctSuffix : ∀ index : Fin 16, position.val < index.val →
      known[index.val] = intermediate[index.val]) :
    recoverOne intermediate known position =
      some (known.set position.val intermediate[position.val] position.isLt) := by
  simp [recoverOne, oracle_search_recovers_guess intermediate known position correctSuffix,
    xor_twice]


noncomputable def recoverRemaining (intermediate : Block) : Nat → Block → Option Block
  | 0, known => some known
  | remaining + 1, known =>
      if valid : remaining < 16 then do
        let updated ← recoverOne intermediate known ⟨remaining, valid⟩
        recoverRemaining intermediate remaining updated
      else none

theorem recover_remaining_correct (intermediate known : Block) (remaining : Nat)
    (bounded : remaining ≤ 16)
    (suffix : ∀ index : Fin 16, remaining ≤ index.val →
      known[index.val] = intermediate[index.val]) :
    recoverRemaining intermediate remaining known = some intermediate := by
  induction remaining generalizing known with
  | zero =>
      have equal : known = intermediate := by
        apply Vector.ext
        intro index bound
        exact suffix ⟨index, bound⟩ (by omega)
      simp [recoverRemaining, equal]
  | succ remaining ih =>
      have valid : remaining < 16 := by omega
      let position : Fin 16 := ⟨remaining, valid⟩
      have correct : ∀ index : Fin 16, position.val < index.val →
          known[index.val] = intermediate[index.val] := by
        intro index later
        change remaining < index.val at later
        apply suffix index
        omega
      have updated := recover_one_exact intermediate known position correct
      have nextSuffix : ∀ index : Fin 16, remaining ≤ index.val →
          (known.set remaining intermediate[remaining] valid)[index.val] =
            intermediate[index.val] := by
        intro index inside
        by_cases same : index.val = remaining
        · subst same
          simp
        · rw [Vector.getElem_set_ne valid index.isLt (Ne.symm same)]
          apply suffix index
          omega
      simp [recoverRemaining, valid, position, updated]
      exact ih (known.set remaining intermediate[remaining] valid) (by omega) nextSuffix

theorem complete_block_recovery (intermediate : Block) :
    recoverRemaining intermediate 16 (Vector.replicate 16 0) = some intermediate := by
  apply recover_remaining_correct
  · decide
  · intro index impossible
    omega


noncomputable def recoverCBC (key iv : Block) : List Block → Option (List Block)
  | [] => some []
  | ciphertext :: rest => do
      let intermediate ← recoverRemaining (Cryptopals.AES128.decrypt key ciphertext)
        16 (Vector.replicate 16 0)
      let following ← recoverCBC key ciphertext rest
      some (Cryptopals.CBC.xorBlock intermediate iv :: following)

theorem recover_cbc_exact (key iv : Block) (ciphertext : List Block) :
    recoverCBC key iv ciphertext = some (Cryptopals.CBC.decrypt key iv ciphertext) := by
  induction ciphertext generalizing iv with
  | nil => rfl
  | cons first rest ih =>
      simp only [recoverCBC, Cryptopals.CBC.decrypt]
      rw [complete_block_recovery]
      simp [ih]

theorem recover_generated_cbc (key iv : Block) (plaintext : List Block) :
    recoverCBC key iv (Cryptopals.CBC.encrypt key iv plaintext) = some plaintext := by
  rw [recover_cbc_exact, Cryptopals.CBC.decrypt_encrypt]


-- The key appears only inside the hidden validity oracle model; the attacker
-- observes Boolean answers and searches all 256 guesses for each position.
def run : IO Unit := IO.println "Padding oracle: confirm 01, recover intermediate bytes, XOR the IV."

end Cryptopals.PaddingOracle
