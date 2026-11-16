import Solution3_17
import Set2ChallengeLedger

set_option autoImplicit false

/-! Boolean-oracle-only finite entry and complete counted readout. Hidden
key/intermediate words occur only in oracle contracts and correctness proofs. -/
namespace Cryptopals.PaddingOracleEntry

open FixedXor PaddingOracle
abbrev Block := AES128.State

def trial (oracle : Block → Bool) (known : Block) (position : Fin 16) (guess : Byte) : Bool :=
  let probe := queryProbe known position guess
  oracle probe && (if position.val = 15 then oracle (flipPenultimate probe) else true)

theorem xor_flip (intermediate probe : Block) :
    CBC.xorBlock intermediate (flipPenultimate probe) = flipPenultimate (CBC.xorBlock intermediate probe) := by
  apply Vector.ext
  intro index bound
  by_cases same : index = 14
  · subst index
    simp [CBC.xorBlock, flipPenultimate, BitVec.xor_assoc]
  · simp [CBC.xorBlock, flipPenultimate, Ne.symm same]

theorem trial_matches_model (oracle : Block → Bool) (intermediate known : Block)
    (position : Fin 16) (guess : Byte)
    (honest : ∀ probe, oracle probe = true ↔ validSuffix (CBC.xorBlock intermediate probe)) :
    trial oracle known position guess = PaddingOracle.oracleAccept intermediate known position guess := by
  apply Bool.eq_iff_iff.mpr
  by_cases last : position.val = 15
  · simp only [trial, last, ↓reduceIte, Bool.and_eq_true, PaddingOracle.oracleAccept, decide_eq_true_eq]
    rw [honest, honest, xor_flip]
  · simp only [trial, last, ↓reduceIte, Bool.and_true,
      PaddingOracle.oracleAccept, decide_eq_true_eq]
    exact honest _

def recoverOne (oracle : Block → Bool) (known : Block) (position : Fin 16) : Option Block :=
  (firstAccepted (trial oracle known position) SingleByteXor.keys).bind
    (fun guess => some (known.set position.val (guess ^^^ paddingByte position) position.isLt))

theorem one_matches_model (oracle : Block → Bool) (intermediate known : Block) (position : Fin 16)
    (honest : ∀ probe, oracle probe = true ↔ validSuffix (CBC.xorBlock intermediate probe)) :
    recoverOne oracle known position = PaddingOracle.recoverOne intermediate known position := by
  have same : trial oracle known position = PaddingOracle.oracleAccept intermediate known position := by
    funext guess
    exact trial_matches_model oracle intermediate known position guess honest
  unfold recoverOne PaddingOracle.recoverOne
  rw [same]
  rfl

def recoverRemaining (oracle : Block → Bool) : Nat → Block → Option Block
  | 0, known => some known
  | remaining + 1, known =>
      if valid : remaining < 16 then
        (recoverOne oracle known ⟨remaining, valid⟩).bind (recoverRemaining oracle remaining)
      else none

theorem remaining_matches_model (oracle : Block → Bool) (intermediate : Block) (remaining : Nat)
    (known : Block) (honest : ∀ probe, oracle probe = true ↔ validSuffix (CBC.xorBlock intermediate probe)) :
    recoverRemaining oracle remaining known = PaddingOracle.recoverRemaining intermediate remaining known := by
  induction remaining generalizing known with
  | zero => rfl
  | succ remaining ih =>
      simp only [recoverRemaining, PaddingOracle.recoverRemaining]
      by_cases valid : remaining < 16
      · simp only [valid, ↓reduceDIte]
        rw [one_matches_model oracle intermediate known ⟨remaining, valid⟩ honest]
        congr 1
        funext updated
        exact ih updated
      · simp only [valid, ↓reduceDIte]

theorem complete_oracle_block (oracle : Block → Bool) (intermediate : Block)
    (honest : ∀ probe, oracle probe = true ↔ validSuffix (CBC.xorBlock intermediate probe)) :
    recoverRemaining oracle 16 (Vector.replicate 16 0) = some intermediate := by
  rw [remaining_matches_model oracle intermediate 16 _ honest]
  exact complete_block_recovery intermediate

abbrev Oracle := Block → Block → Bool

def OracleCorrect (key : Block) (oracle : Oracle) : Prop :=
  ∀ ciphertext probe, oracle ciphertext probe = true ↔
    validSuffix (CBC.xorBlock (AES128.decrypt key ciphertext) probe)

def recoverCBC (oracle : Oracle) (iv : Block) : List Block → Option (List Block)
  | [] => some []
  | ciphertext :: rest =>
      (recoverRemaining (oracle ciphertext) 16 (Vector.replicate 16 0)).bind fun intermediate =>
        (recoverCBC oracle ciphertext rest).map (fun following => CBC.xorBlock intermediate iv :: following)

theorem complete_oracle_cbc (key : Block) (oracle : Oracle) (iv : Block) (ciphertext : List Block)
    (honest : OracleCorrect key oracle) :
    recoverCBC oracle iv ciphertext = some (CBC.decrypt key iv ciphertext) := by
  induction ciphertext generalizing iv with
  | nil => rfl
  | cons first rest ih =>
      simp only [recoverCBC, CBC.decrypt]
      rw [complete_oracle_block (oracle first) (AES128.decrypt key first) (honest first)]
      simp only [Option.bind_some, ih, Option.map_some]

def recoverMessage (oracle : Oracle) (iv : Block) (ciphertext : List Block) : Option (List Byte) :=
  (recoverCBC oracle iv ciphertext).bind fun blocks => PaddingValidation.unpad 16 (blocks.flatMap Vector.toList)

theorem complete_framed_message (key : Block) (oracle : Oracle) (iv : Block)
    (plaintext : List Byte) (blocks : List Block) (honest : OracleCorrect key oracle)
    (framed : blocks.flatMap Vector.toList = PKCS7.padded 16 plaintext) :
    recoverMessage oracle iv (CBC.encrypt key iv blocks) = some plaintext := by
  rw [recoverMessage, complete_oracle_cbc key oracle iv _ honest, CBC.decrypt_encrypt, Option.bind_some, framed]
  have inverse := PaddingValidation.unpad_pad 16 plaintext (by decide)
  simpa [PKCS7.pad, PKCS7.validSize] using inverse

def trialQueries (oracle : Block → Bool) (known : Block) (position : Fin 16) (guess : Byte) : Nat :=
  1 + if position.val = 15 ∧ oracle (queryProbe known position guess) = true then 1 else 0

def searchQueries (accepts : Byte → Bool) (cost : Byte → Nat) : List Byte → Nat
  | [] => 0
  | guess :: rest => cost guess + if accepts guess then 0 else searchQueries accepts cost rest

theorem search_queries_bound (accepts : Byte → Bool) (cost : Byte → Nat) (cap : Nat)
    (candidates : List Byte) (bounded : ∀ guess, cost guess ≤ cap) :
    searchQueries accepts cost candidates ≤ cap * candidates.length := by
  induction candidates with
  | nil => simp [searchQueries]
  | cons first rest ih =>
      have firstBound := bounded first
      simp only [searchQueries, List.length_cons, Nat.mul_add, Nat.mul_one]
      split <;> omega

def byteQueries (oracle : Block → Bool) (known : Block) (position : Fin 16) : Nat :=
  searchQueries (trial oracle known position) (trialQueries oracle known position) SingleByteXor.keys

theorem byte_queries_bound (oracle : Block → Bool) (known : Block) (position : Fin 16) :
    byteQueries oracle known position ≤ (if position.val = 15 then 2 else 1) * 256 := by
  have bound := search_queries_bound (trial oracle known position) (trialQueries oracle known position)
    (if position.val = 15 then 2 else 1) SingleByteXor.keys (by
      intro guess
      unfold trialQueries
      by_cases last : position.val = 15 <;> simp only [last, ↓reduceIte, false_and]
      · split <;> omega
      · omega)
  simpa only [byteQueries, SingleByteXor.keys, List.length_ofFn] using bound

def remainingQueries (oracle : Block → Bool) : Nat → Block → Nat
  | 0, _ => 0
  | remaining + 1, known =>
      if valid : remaining < 16 then
        byteQueries oracle known ⟨remaining, valid⟩ +
          match recoverOne oracle known ⟨remaining, valid⟩ with
          | none => 0
          | some updated => remainingQueries oracle remaining updated
      else 0

theorem remaining_queries_bound (oracle : Block → Bool) (remaining : Nat) (known : Block)
    (bounded : remaining ≤ 16) :
    remainingQueries oracle remaining known ≤ remaining * 256 + (if remaining = 16 then 256 else 0) := by
  induction remaining generalizing known with
  | zero => simp [remainingQueries]
  | succ remaining ih =>
      have valid : remaining < 16 := by omega
      have byteBound := byte_queries_bound oracle known ⟨remaining, valid⟩
      simp only [remainingQueries, valid, ↓reduceDIte]
      have following : (match recoverOne oracle known ⟨remaining, valid⟩ with
          | none => 0
          | some updated => remainingQueries oracle remaining updated) ≤ remaining * 256 := by
        cases returned : recoverOne oracle known ⟨remaining, valid⟩ with
        | none => exact Nat.zero_le _
        | some updated =>
            have recursive := ih updated (by omega)
            have not16 : remaining ≠ 16 := by omega
            simpa only [ite_eq_right not16, Nat.add_zero] using recursive
      change byteQueries oracle known ⟨remaining, valid⟩ ≤ (if remaining = 15 then 2 else 1) * 256 at byteBound
      by_cases last : remaining = 15
      · rw [ite_eq_left last] at byteBound
        have current : remaining + 1 = 16 := by omega
        rw [ite_eq_left current]
        omega
      · rw [ite_eq_right last] at byteBound
        have current : remaining + 1 ≠ 16 := by omega
        rw [ite_eq_right current]
        omega

def chainQueries (oracle : Oracle) : List Block → Nat
  | [] => 0
  | first :: rest =>
      remainingQueries (oracle first) 16 (Vector.replicate 16 0) +
        match recoverRemaining (oracle first) 16 (Vector.replicate 16 0) with
        | none => 0
        | some _ => chainQueries oracle rest

theorem complete_query_budget (oracle : Oracle) (ciphertext : List Block) :
    chainQueries oracle ciphertext ≤ 4352 * ciphertext.length := by
  induction ciphertext with
  | nil => simp [chainQueries]
  | cons first rest ih =>
      have bound := remaining_queries_bound (oracle first) 16 (Vector.replicate 16 0) (by decide)
      change remainingQueries (oracle first) 16 (Vector.replicate 16 0) ≤ 4352 at bound
      simp only [chainQueries, List.length_cons, Nat.mul_add, Nat.mul_one]
      split <;> omega

end Cryptopals.PaddingOracleEntry
