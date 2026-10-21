import Solution7_55
import Mathlib.Data.BitVec
import Mathlib.Data.Fintype.Basic
import Mathlib.Data.List.GetD
import Mathlib.Tactic.Abel
import Mathlib.Tactic.FinCases

/-! The reversible word update used by Wang/Naito message modification. -/
namespace Cryptopals.MD4ModificationCore

abbrev Word := BitVec 32

def choose (b c d : Word) : Word := (b &&& c) ||| ((~~~ b) &&& d)
def majority (b c d : Word) : Word := (b &&& c) ||| (b &&& d) ||| (c &&& d)
def parity (b c d : Word) : Word := b ^^^ c ^^^ d

def forwardWord (a f word constant : Word) (rotation : Nat) : Word :=
  (a + f + word + constant).rotateLeft rotation

def recoverWord (a f output constant : Word) (rotation : Nat) : Word :=
  output.rotateRight rotation - a - f - constant

theorem rotate_left_right_cancel (x : Word) (rotation : Nat)
    (within : rotation < 32) :
    (x.rotateLeft rotation).rotateRight rotation = x := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index indexWithin
  rw [BitVec.getLsbD_rotateRight_of_lt within]
  by_cases lower : index < 32 - rotation
  · simp only [lower, ↓reduceIte]
    rw [BitVec.getLsbD_rotateLeft_of_le within]
    have notLow : ¬ rotation + index < rotation := by omega
    have upper : rotation + index < 32 := by omega
    have difference : rotation + index - rotation = index := by omega
    simp [notLow, upper, difference]
  · simp only [lower, ↓reduceIte]
    rw [BitVec.getLsbD_rotateLeft_of_le within]
    have low : index - (32 - rotation) < rotation := by omega
    have equality : 32 - rotation + (index - (32 - rotation)) = index := by omega
    simp [low, equality, indexWithin]

theorem rotate_right_left_cancel (x : Word) (rotation : Nat)
    (within : rotation < 32) :
    (x.rotateRight rotation).rotateLeft rotation = x := by
  apply BitVec.eq_of_getLsbD_eq_iff.mpr
  intro index indexWithin
  rw [BitVec.getLsbD_rotateLeft_of_le within]
  by_cases low : index < rotation
  · simp only [low, ↓reduceIte]
    rw [BitVec.getLsbD_rotateRight_of_lt within]
    have notLow : ¬ 32 - rotation + index < 32 - rotation := by omega
    have upper : 32 - rotation + index < 32 := by omega
    have difference : 32 - rotation + index - (32 - rotation) = index := by omega
    simp [notLow, upper, difference]
  · simp only [low, ↓reduceIte]
    rw [BitVec.getLsbD_rotateRight_of_lt within]
    have upper : index - rotation < 32 - rotation := by omega
    have equality : rotation + (index - rotation) = index := by omega
    simp [upper, equality, indexWithin]

theorem modular_word_recovery (a f word constant : Word) :
    a + f + word + constant - a - f - constant = word := by
  abel

theorem modular_word_forcing (a f output constant : Word) :
    a + f + (output - a - f - constant) + constant = output := by
  abel

theorem recover_word_any_rotation (a f word constant : Word)
    (rotation : Nat) (within : rotation < 32) :
    recoverWord a f (forwardWord a f word constant rotation)
      constant rotation = word := by
  simp only [recoverWord, forwardWord]
  rw [rotate_left_right_cancel _ rotation within]
  exact modular_word_recovery a f word constant

theorem force_word_any_rotation (a f output constant : Word)
    (rotation : Nat) (within : rotation < 32) :
    forwardWord a f (recoverWord a f output constant rotation)
      constant rotation = output := by
  simp only [recoverWord, forwardWord]
  rw [modular_word_forcing, rotate_right_left_cancel _ rotation within]

theorem recover_word_rotation3 (a f word constant : Word) :
    recoverWord a f (forwardWord a f word constant 3) constant 3 = word := by
  exact recover_word_any_rotation a f word constant 3 (by decide)

theorem recover_word_rotation5 (a f word constant : Word) :
    recoverWord a f (forwardWord a f word constant 5) constant 5 = word := by
  exact recover_word_any_rotation a f word constant 5 (by decide)

theorem recover_word_rotation7 (a f word constant : Word) :
    recoverWord a f (forwardWord a f word constant 7) constant 7 = word := by
  exact recover_word_any_rotation a f word constant 7 (by decide)

theorem recover_word_rotation9 (a f word constant : Word) :
    recoverWord a f (forwardWord a f word constant 9) constant 9 = word := by
  exact recover_word_any_rotation a f word constant 9 (by decide)

theorem recover_word_rotation11 (a f word constant : Word) :
    recoverWord a f (forwardWord a f word constant 11) constant 11 = word := by
  exact recover_word_any_rotation a f word constant 11 (by decide)

theorem recover_word_rotation13 (a f word constant : Word) :
    recoverWord a f (forwardWord a f word constant 13) constant 13 = word := by
  exact recover_word_any_rotation a f word constant 13 (by decide)

theorem recover_word_rotation15 (a f word constant : Word) :
    recoverWord a f (forwardWord a f word constant 15) constant 15 = word := by
  exact recover_word_any_rotation a f word constant 15 (by decide)

theorem recover_word_rotation19 (a f word constant : Word) :
    recoverWord a f (forwardWord a f word constant 19) constant 19 = word := by
  exact recover_word_any_rotation a f word constant 19 (by decide)

theorem force_word_rotation3 (a f output constant : Word) :
    forwardWord a f (recoverWord a f output constant 3) constant 3 = output := by
  exact force_word_any_rotation a f output constant 3 (by decide)

theorem force_word_rotation5 (a f output constant : Word) :
    forwardWord a f (recoverWord a f output constant 5) constant 5 = output := by
  exact force_word_any_rotation a f output constant 5 (by decide)

theorem force_word_rotation7 (a f output constant : Word) :
    forwardWord a f (recoverWord a f output constant 7) constant 7 = output := by
  exact force_word_any_rotation a f output constant 7 (by decide)

theorem force_word_rotation9 (a f output constant : Word) :
    forwardWord a f (recoverWord a f output constant 9) constant 9 = output := by
  exact force_word_any_rotation a f output constant 9 (by decide)

theorem force_word_rotation11 (a f output constant : Word) :
    forwardWord a f (recoverWord a f output constant 11) constant 11 = output := by
  exact force_word_any_rotation a f output constant 11 (by decide)

theorem force_word_rotation13 (a f output constant : Word) :
    forwardWord a f (recoverWord a f output constant 13) constant 13 = output := by
  exact force_word_any_rotation a f output constant 13 (by decide)

theorem force_word_rotation15 (a f output constant : Word) :
    forwardWord a f (recoverWord a f output constant 15) constant 15 = output := by
  exact force_word_any_rotation a f output constant 15 (by decide)

theorem force_word_rotation19 (a f output constant : Word) :
    forwardWord a f (recoverWord a f output constant 19) constant 19 = output := by
  exact force_word_any_rotation a f output constant 19 (by decide)

def validRotation (rotation : Nat) : Prop :=
  rotation ∈ [3, 5, 7, 9, 11, 13, 15, 19]

theorem md4_step_rotation_valid :
    ∀ round : Fin 3, ∀ step : Fin 16,
      validRotation (Cryptopals.MD4.shift round.val step.val) := by
  intro round
  fin_cases round
  all_goals intro step
  all_goals fin_cases step
  all_goals simp [validRotation, Cryptopals.MD4.shift]

theorem recover_word_of_valid_rotation (a f word constant : Word)
    (rotation : Nat) (valid : validRotation rotation) :
    recoverWord a f (forwardWord a f word constant rotation)
      constant rotation = word := by
  simp only [validRotation, List.mem_cons, List.not_mem_nil, or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact recover_word_rotation3 a f word constant
  · exact recover_word_rotation5 a f word constant
  · exact recover_word_rotation7 a f word constant
  · exact recover_word_rotation9 a f word constant
  · exact recover_word_rotation11 a f word constant
  · exact recover_word_rotation13 a f word constant
  · exact recover_word_rotation15 a f word constant
  · exact recover_word_rotation19 a f word constant

theorem force_word_of_valid_rotation (a f output constant : Word)
    (rotation : Nat) (valid : validRotation rotation) :
    forwardWord a f (recoverWord a f output constant rotation)
      constant rotation = output := by
  simp only [validRotation, List.mem_cons, List.not_mem_nil, or_false] at valid
  rcases valid with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  · exact force_word_rotation3 a f output constant
  · exact force_word_rotation5 a f output constant
  · exact force_word_rotation7 a f output constant
  · exact force_word_rotation9 a f output constant
  · exact force_word_rotation11 a f output constant
  · exact force_word_rotation13 a f output constant
  · exact force_word_rotation15 a f output constant
  · exact force_word_rotation19 a f output constant

def forwardFirst (a b c d word : Word) (rotation : Nat) : Word :=
  (a + choose b c d + word).rotateLeft rotation

def recoverFirstWord (a b c d output : Word) (rotation : Nat) : Word :=
  output.rotateRight rotation - a - choose b c d

theorem recover_first_word_rotation3 (a b c d word : Word) :
    recoverFirstWord a b c d (forwardFirst a b c d word 3) 3 = word := by
  simpa [recoverFirstWord, forwardFirst, forwardWord, recoverWord] using
    recover_word_rotation3 a (choose b c d) word 0

theorem recover_first_word (a b c d word : Word) (rotation : Nat)
    (valid : validRotation rotation) :
    recoverFirstWord a b c d (forwardFirst a b c d word rotation)
      rotation = word := by
  simpa [recoverFirstWord, forwardFirst, forwardWord, recoverWord] using
    recover_word_of_valid_rotation a (choose b c d) word 0 rotation valid

theorem force_first_word (a b c d output : Word) (rotation : Nat)
    (valid : validRotation rotation) :
    forwardFirst a b c d (recoverFirstWord a b c d output rotation)
      rotation = output := by
  simpa [recoverFirstWord, forwardFirst, forwardWord, recoverWord] using
    force_word_of_valid_rotation a (choose b c d) output 0 rotation valid

def forwardSecond (a b c d word : Word) (rotation : Nat) : Word :=
  forwardWord a (majority b c d) word 0x5a827999 rotation

def recoverSecondWord (a b c d output : Word) (rotation : Nat) : Word :=
  recoverWord a (majority b c d) output 0x5a827999 rotation

theorem recover_second_word (a b c d word : Word) (rotation : Nat)
    (valid : validRotation rotation) :
    recoverSecondWord a b c d (forwardSecond a b c d word rotation)
      rotation = word := by
  exact recover_word_of_valid_rotation a (majority b c d) word
    0x5a827999 rotation valid

theorem force_second_word (a b c d output : Word) (rotation : Nat)
    (valid : validRotation rotation) :
    forwardSecond a b c d (recoverSecondWord a b c d output rotation)
      rotation = output := by
  exact force_word_of_valid_rotation a (majority b c d) output
    0x5a827999 rotation valid

def forwardThird (a b c d word : Word) (rotation : Nat) : Word :=
  forwardWord a (parity b c d) word 0x6ed9eba1 rotation

def recoverThirdWord (a b c d output : Word) (rotation : Nat) : Word :=
  recoverWord a (parity b c d) output 0x6ed9eba1 rotation

theorem recover_third_word (a b c d word : Word) (rotation : Nat)
    (valid : validRotation rotation) :
    recoverThirdWord a b c d (forwardThird a b c d word rotation)
      rotation = word := by
  exact recover_word_of_valid_rotation a (parity b c d) word
    0x6ed9eba1 rotation valid

theorem force_third_word (a b c d output : Word) (rotation : Nat)
    (valid : validRotation rotation) :
    forwardThird a b c d (recoverThirdWord a b c d output rotation)
      rotation = output := by
  exact force_word_of_valid_rotation a (parity b c d) output
    0x6ed9eba1 rotation valid

def inputWord (block : Vector Word 16) (round step : Nat) : Word :=
  block.toList.getD (Cryptopals.MD4.wordIndex round step) 0

theorem md4_word_index_within :
    ∀ round : Fin 3, ∀ step : Fin 16,
      Cryptopals.MD4.wordIndex round.val step.val < 16 := by
  intro round
  fin_cases round
  all_goals intro step
  all_goals fin_cases step
  all_goals simp [Cryptopals.MD4.wordIndex]

def rewriteWord (block : Vector Word 16) (round : Fin 3)
    (step : Fin 16) (newWord : Word) : Vector Word 16 :=
  block.set (Cryptopals.MD4.wordIndex round.val step.val) newWord
    (md4_word_index_within round step)

theorem input_word_after_rewrite (block : Vector Word 16)
    (round : Fin 3) (step : Fin 16) (newWord : Word) :
    inputWord (rewriteWord block round step newWord)
      round.val step.val = newWord := by
  have within := md4_word_index_within round step
  unfold inputWord
  rw [List.getD_eq_getElem _ _ (by simpa using within)]
  simp [rewriteWord]

theorem rewrite_preserves_other_word (block : Vector Word 16)
    (round : Fin 3) (step : Fin 16) (newWord : Word)
    (other : Fin 16)
    (different : Cryptopals.MD4.wordIndex round.val step.val ≠ other.val) :
    (rewriteWord block round step newWord)[other.val] = block[other.val] := by
  exact Vector.getElem_set_ne
    (md4_word_index_within round step) other.isLt different

theorem first_round_step_output (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Nat) :
    (Cryptopals.MD4.roundStep state 0 step block)[1] =
      forwardFirst state[0] state[1] state[2] state[3]
        (inputWord block 0 step) (Cryptopals.MD4.shift 0 step) := by
  simp [Cryptopals.MD4.roundStep, forwardFirst, choose, inputWord]

theorem second_round_step_output (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Nat) :
    (Cryptopals.MD4.roundStep state 1 step block)[1] =
      forwardSecond state[0] state[1] state[2] state[3]
        (inputWord block 1 step) (Cryptopals.MD4.shift 1 step) := by
  simp [Cryptopals.MD4.roundStep, forwardSecond, forwardWord,
    majority, inputWord]

theorem third_round_step_output (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Nat) :
    (Cryptopals.MD4.roundStep state 2 step block)[1] =
      forwardThird state[0] state[1] state[2] state[3]
        (inputWord block 2 step) (Cryptopals.MD4.shift 2 step) := by
  simp [Cryptopals.MD4.roundStep, forwardThird, forwardWord,
    parity, inputWord]

/-- Rewriting the indexed message word makes a first-round MD4 step attain
    any requested 32-bit output, with all arithmetic modulo `2^32`. -/
theorem first_round_rewrite_forces_output (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Fin 16) (target : Word) :
    (Cryptopals.MD4.roundStep state 0 step.val
      (rewriteWord block ⟨0, by decide⟩ step
        (recoverFirstWord state[0] state[1] state[2] state[3]
          target (Cryptopals.MD4.shift 0 step.val))))[1] = target := by
  rw [first_round_step_output, input_word_after_rewrite]
  exact force_first_word state[0] state[1] state[2] state[3]
    target (Cryptopals.MD4.shift 0 step.val)
    (md4_step_rotation_valid ⟨0, by decide⟩ step)

theorem second_round_rewrite_forces_output (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Fin 16) (target : Word) :
    (Cryptopals.MD4.roundStep state 1 step.val
      (rewriteWord block ⟨1, by decide⟩ step
        (recoverSecondWord state[0] state[1] state[2] state[3]
          target (Cryptopals.MD4.shift 1 step.val))))[1] = target := by
  rw [second_round_step_output, input_word_after_rewrite]
  exact force_second_word state[0] state[1] state[2] state[3]
    target (Cryptopals.MD4.shift 1 step.val)
    (md4_step_rotation_valid ⟨1, by decide⟩ step)

theorem third_round_rewrite_forces_output (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Fin 16) (target : Word) :
    (Cryptopals.MD4.roundStep state 2 step.val
      (rewriteWord block ⟨2, by decide⟩ step
        (recoverThirdWord state[0] state[1] state[2] state[3]
          target (Cryptopals.MD4.shift 2 step.val))))[1] = target := by
  rw [third_round_step_output, input_word_after_rewrite]
  exact force_third_word state[0] state[1] state[2] state[3]
    target (Cryptopals.MD4.shift 2 step.val)
    (md4_step_rotation_valid ⟨2, by decide⟩ step)

/-- The actual first-round step schedule, represented recursively for prefix invariants. -/
def firstRoundPrefix (state : Cryptopals.MD4.State)
    (block : Vector Word 16) : Nat → Cryptopals.MD4.State
  | 0 => state
  | steps + 1 => Cryptopals.MD4.roundStep
      (firstRoundPrefix state block steps) 0 steps block

theorem first_round_read (block : Vector Word 16) (step : Nat)
    (within : step < 16) :
    inputWord block 0 step = block[step] := by
  unfold inputWord
  simp [Cryptopals.MD4.wordIndex, within]

theorem preceding_first_round_step_unchanged (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Fin 16) (earlier : Nat)
    (before : earlier < step.val) (newWord : Word) :
    Cryptopals.MD4.roundStep state 0 earlier
      (rewriteWord block ⟨0, by decide⟩ step newWord) =
      Cryptopals.MD4.roundStep state 0 earlier block := by
  have hwithin : earlier < 16 := lt_trans before step.isLt
  have hword :
      (rewriteWord block ⟨0, by decide⟩ step newWord)[earlier] =
        block[earlier] := by
    have hne : Cryptopals.MD4.wordIndex 0 step.val ≠ earlier := by
      simp [Cryptopals.MD4.wordIndex]
      omega
    simpa using rewrite_preserves_other_word block ⟨0, by decide⟩ step
      newWord ⟨earlier, hwithin⟩ hne
  have hread :
      inputWord (rewriteWord block ⟨0, by decide⟩ step newWord) 0 earlier =
        inputWord block 0 earlier := by
    rw [first_round_read _ earlier hwithin, first_round_read _ earlier hwithin]
    exact hword
  unfold inputWord at hread
  unfold Cryptopals.MD4.roundStep
  rw [hread]

/-- Changing message word i leaves every earlier first-round state unchanged. -/
theorem prefix_rewrite_preserves_before (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Fin 16) (newWord : Word)
    (count : Nat) (bound : count ≤ step.val) :
    firstRoundPrefix state (rewriteWord block ⟨0, by decide⟩ step newWord) count =
      firstRoundPrefix state block count := by
  induction count with
  | zero => rfl
  | succ count ih =>
      have before : count < step.val := by omega
      simp only [firstRoundPrefix]
      rw [ih (by omega), preceding_first_round_step_unchanged _ _ step count before newWord]

/-- After preserving the prefix, a backward word update forces step i in context. -/
theorem prefix_rewrite_forces_next (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Fin 16) (target : Word) :
    (firstRoundPrefix state
      (rewriteWord block ⟨0, by decide⟩ step
        (recoverFirstWord
          (firstRoundPrefix state block step.val)[0]
          (firstRoundPrefix state block step.val)[1]
          (firstRoundPrefix state block step.val)[2]
          (firstRoundPrefix state block step.val)[3]
          target (Cryptopals.MD4.shift 0 step.val)))
      (step.val + 1))[1] = target := by
  change (Cryptopals.MD4.roundStep
    (firstRoundPrefix state (rewriteWord block ⟨0, by decide⟩ step _) step.val)
    0 step.val (rewriteWord block ⟨0, by decide⟩ step _))[1] = target
  rw (occs := .pos [1]) [prefix_rewrite_preserves_before state block step _ step.val (le_refl _)]
  exact first_round_rewrite_forces_output
    (firstRoundPrefix state block step.val) block step target

theorem first_round_prefix_eq_foldl (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (steps : Nat) :
    firstRoundPrefix state block steps =
      (List.range steps).foldl
        (fun current index => Cryptopals.MD4.roundStep current 0 index block)
        state := by
  induction steps with
  | zero => rfl
  | succ steps ih =>
      simp [firstRoundPrefix, List.range_succ, ih]


/-- Rewrite exactly the message word consumed by the chosen first-round step. -/
def forceFirstRoundStep (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Fin 16) (target : Word) :
    Vector Word 16 :=
  let current := firstRoundPrefix state block step.val
  rewriteWord block ⟨0, by decide⟩ step
    (recoverFirstWord current[0] current[1] current[2] current[3]
      target (Cryptopals.MD4.shift 0 step.val))

theorem force_first_round_step_preserves_prefix (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Fin 16) (target : Word)
    (count : Nat) (bound : count ≤ step.val) :
    firstRoundPrefix state (forceFirstRoundStep state block step target) count =
      firstRoundPrefix state block count := by
  simpa [forceFirstRoundStep] using
    prefix_rewrite_preserves_before state block step
      (let current := firstRoundPrefix state block step.val
       recoverFirstWord current[0] current[1] current[2] current[3]
        target (Cryptopals.MD4.shift 0 step.val)) count bound

theorem force_first_round_step_forces_output (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (step : Fin 16) (target : Word) :
    (firstRoundPrefix state (forceFirstRoundStep state block step target)
      (step.val + 1))[1] = target := by
  simpa [forceFirstRoundStep] using prefix_rewrite_forces_next state block step target

/-- Sequentially force up to sixteen first-round step outputs. -/
def forceFirstRound (state : Cryptopals.MD4.State) (block : Vector Word 16)
    (targets : Fin 16 → Word) : Nat → Vector Word 16
  | 0 => block
  | count + 1 =>
      if within : count < 16 then
        forceFirstRoundStep state (forceFirstRound state block targets count)
          ⟨count, within⟩ (targets ⟨count, within⟩)
      else forceFirstRound state block targets count

theorem force_first_round_succ (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word)
    (count : Nat) (within : count < 16) :
    forceFirstRound state block targets (count + 1) =
      forceFirstRoundStep state (forceFirstRound state block targets count)
        ⟨count, within⟩ (targets ⟨count, within⟩) := by
  simp [forceFirstRound, within]

/-- Later rewrites preserve every output already forced in the prefix. -/
theorem force_first_round_preserves_all_targets (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word)
    (count : Nat) (countWithin : count ≤ 16)
    (step : Fin 16) (before : step.val < count) :
    (firstRoundPrefix state (forceFirstRound state block targets count)
      (step.val + 1))[1] = targets step := by
  induction count with
  | zero => omega
  | succ count ih =>
      have within : count < 16 := by omega
      rw [force_first_round_succ state block targets count within]
      by_cases current : step.val = count
      · have same : step = ⟨count, within⟩ := Fin.ext current
        subst step
        exact force_first_round_step_forces_output state
          (forceFirstRound state block targets count) ⟨count, within⟩
          (targets ⟨count, within⟩)
      · have earlier : step.val < count := by omega
        have bound : step.val + 1 ≤ count := by omega
        have preserved := force_first_round_step_preserves_prefix state
          (forceFirstRound state block targets count) ⟨count, within⟩
          (targets ⟨count, within⟩) (step.val + 1) (by simpa using bound)
        rw [preserved]
        exact ih (by omega) earlier

theorem force_first_round_all_sixteen_targets (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word) (step : Fin 16) :
    (firstRoundPrefix state (forceFirstRound state block targets 16)
      (step.val + 1))[1] = targets step := by
  exact force_first_round_preserves_all_targets state block targets 16 (by decide)
    step step.isLt

/-- All sixteen requested outputs hold in the MD4 compression fold. -/
theorem force_first_round_actual_foldl_targets (state : Cryptopals.MD4.State)
    (block : Vector Word 16) (targets : Fin 16 → Word) (step : Fin 16) :
    ((List.range (step.val + 1)).foldl
      (fun current index => Cryptopals.MD4.roundStep current 0 index
        (forceFirstRound state block targets 16)) state)[1] = targets step := by
  rw [← first_round_prefix_eq_foldl]
  exact force_first_round_all_sixteen_targets state block targets step


end Cryptopals.MD4ModificationCore
