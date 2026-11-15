import MD4StepWork55
import MD4FirstMiddleTail55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! Source-refined forward/inverse-step counts for the complete initial
sixteen target writes. Prefix replays are charged every time they occur;
no cache or paper-average saving is assumed. Mask/array/control operations
remain separate units. Generated private stage lemmas preserve every source
equation; the public final theorem is for every initial block. -/
namespace Cryptopals.MD4FirstRoundWork55

open MD4ModificationCore
abbrev Word := BitVec 32
abbrev Block := Vector Word 16
abbrev Report := MD4StepWork55.Report Block

def firstPrefix (state : MD4.State) (block : Block) (count : Nat) : MD4StepWork55.Report MD4.State :=
  MD4StepWork55.walk (fun index current => MD4.roundStep current 0 index block) state count

theorem prefix_result (state : MD4.State) (block : Block) (count : Nat) :
    (firstPrefix state block count).value = firstRoundPrefix state block count := by
  induction count with
  | zero => rfl
  | succ count ih =>
      simp only [firstPrefix, MD4StepWork55.walk] at ih ⊢
      rw [ih]
      rfl

theorem prefix_forward (state : MD4.State) (block : Block) (count : Nat) :
    (firstPrefix state block count).forward = count := MD4StepWork55.walk_forward _ _ _

theorem prefix_inverse (state : MD4.State) (block : Block) (count : Nat) :
    (firstPrefix state block count).inverse = 0 := MD4StepWork55.walk_inverse _ _ _

def force (state : MD4.State) (block : Block) (index : Fin 16) (target : Word) : Report :=
  let before := firstPrefix state block index.val
  let word := recoverFirstWord before.value[0] before.value[1] before.value[2] before.value[3]
    target (MD4.shift 0 index.val)
  ⟨rewriteWord block ⟨0, by decide⟩ index word, before.forward, before.inverse + 1⟩

theorem force_result (state : MD4.State) (block : Block) (index : Fin 16) (target : Word) :
    (force state block index target).value = forceFirstRoundStep state block index target := by
  simp only [force, prefix_result, forceFirstRoundStep]

theorem force_forward (state : MD4.State) (block : Block) (index : Fin 16) (target : Word) :
    (force state block index target).forward = index.val := by
  simp only [force, prefix_forward]

theorem force_inverse (state : MD4.State) (block : Block) (index : Fin 16) (target : Word) :
    (force state block index target).inverse = 1 := by
  simp only [force, prefix_inverse, Nat.zero_add]

def writeTarget (block : Block) (index : Fin 16) (ref1 ref2 : Nat)
    (target : Word → Word → Word → Word) : Report :=
  let raw := firstPrefix MD4.initial block (index.val + 1)
  let first := firstPrefix MD4.initial block ref1
  let second := firstPrefix MD4.initial block ref2
  let after := force MD4.initial block index (target raw.value[1] first.value[1] second.value[1])
  ⟨after.value, raw.forward + first.forward + second.forward + after.forward,
    raw.inverse + first.inverse + second.inverse + after.inverse⟩

theorem write_result (block : Block) (index : Fin 16) (ref1 ref2 : Nat)
    (target : Word → Word → Word → Word) :
    (writeTarget block index ref1 ref2 target).value =
      forceFirstRoundStep MD4.initial block index
        (target (firstRoundPrefix MD4.initial block (index.val + 1))[1]
          (firstRoundPrefix MD4.initial block ref1)[1]
          (firstRoundPrefix MD4.initial block ref2)[1]) := by
  simp only [writeTarget, force_result, prefix_result]

theorem write_forward (block : Block) (index : Fin 16) (ref1 ref2 : Nat)
    (target : Word → Word → Word → Word) :
    (writeTarget block index ref1 ref2 target).forward = 2 * index.val + 1 + ref1 + ref2 := by
  simp only [writeTarget, force_forward, prefix_forward]
  omega

theorem write_inverse (block : Block) (index : Fin 16) (ref1 ref2 : Nat)
    (target : Word → Word → Word → Word) :
    (writeTarget block index ref1 ref2 target).inverse = 1 := by
  simp only [writeTarget, force_inverse, prefix_inverse, Nat.zero_add]

def afterA1 (block : Block) : Report :=
  writeTarget block ⟨0, by decide⟩ 0 0 (fun raw first _second => MD4NaitoPrefix55.a1Target raw first)

private theorem afterA1_result (block : Block) :
    (afterA1 block).value = MD4NaitoPrefix55.afterA1 block := by
  simp only [afterA1, write_result, MD4NaitoPrefix55.afterA1, firstRoundPrefix]

private theorem afterA1_forward (block : Block) :
    (afterA1 block).forward = 1 := by
  simp only [afterA1, write_forward]

private theorem afterA1_inverse (block : Block) :
    (afterA1 block).inverse = 1 := by
  simp only [afterA1, write_inverse]

def afterD1 (block : Block) : Report :=
  MD4StepWork55.bind (afterA1 block) (fun prior => writeTarget prior ⟨1, by decide⟩ 1 0 (fun raw first _second => MD4NaitoPrefix55.d1Target raw first))

private theorem afterD1_result (block : Block) :
    (afterD1 block).value = MD4NaitoPrefix55.afterD1 block := by
  simp only [afterD1, MD4StepWork55.bind_value, afterA1_result, write_result, MD4NaitoPrefix55.afterD1]

private theorem afterD1_forward (block : Block) :
    (afterD1 block).forward = 5 := by
  simp only [afterD1, MD4StepWork55.bind_forward, afterA1_forward, write_forward]

private theorem afterD1_inverse (block : Block) :
    (afterD1 block).inverse = 2 := by
  simp only [afterD1, MD4StepWork55.bind_inverse, afterA1_inverse, write_inverse]

def afterC1 (block : Block) : Report :=
  MD4StepWork55.bind (afterD1 block) (fun prior => writeTarget prior ⟨2, by decide⟩ 2 0 (fun raw first _second => MD4NaitoPrefix55.c1Target raw first))

private theorem afterC1_result (block : Block) :
    (afterC1 block).value = MD4NaitoPrefix55.afterC1 block := by
  simp only [afterC1, MD4StepWork55.bind_value, afterD1_result, write_result, MD4NaitoPrefix55.afterC1]

private theorem afterC1_forward (block : Block) :
    (afterC1 block).forward = 12 := by
  simp only [afterC1, MD4StepWork55.bind_forward, afterD1_forward, write_forward]

private theorem afterC1_inverse (block : Block) :
    (afterC1 block).inverse = 3 := by
  simp only [afterC1, MD4StepWork55.bind_inverse, afterD1_inverse, write_inverse]

def preparedPrefix (block : Block) : Report :=
  MD4StepWork55.bind (afterC1 block) (fun prior => writeTarget prior ⟨3, by decide⟩ 0 0 (fun raw _first _second => MD4NaitoPrefix55.b1Target raw))

private theorem preparedPrefix_result (block : Block) :
    (preparedPrefix block).value = MD4NaitoPrefix55.preparedPrefix block := by
  simp only [preparedPrefix, MD4StepWork55.bind_value, afterC1_result, write_result, MD4NaitoPrefix55.preparedPrefix]

private theorem preparedPrefix_forward (block : Block) :
    (preparedPrefix block).forward = 19 := by
  simp only [preparedPrefix, MD4StepWork55.bind_forward, afterC1_forward, write_forward]

private theorem preparedPrefix_inverse (block : Block) :
    (preparedPrefix block).inverse = 4 := by
  simp only [preparedPrefix, MD4StepWork55.bind_inverse, afterC1_inverse, write_inverse]

def afterA2 (block : Block) : Report :=
  MD4StepWork55.bind (preparedPrefix block) (fun prior => writeTarget prior ⟨4, by decide⟩ 4 0 (fun raw first _second => MD4FirstLowGuards55.a2Target raw first))

private theorem afterA2_result (block : Block) :
    (afterA2 block).value = MD4FirstLowGuards55.afterA2 block := by
  simp only [afterA2, MD4StepWork55.bind_value, preparedPrefix_result, write_result, MD4FirstLowGuards55.afterA2]

private theorem afterA2_forward (block : Block) :
    (afterA2 block).forward = 32 := by
  simp only [afterA2, MD4StepWork55.bind_forward, preparedPrefix_forward, write_forward]

private theorem afterA2_inverse (block : Block) :
    (afterA2 block).inverse = 5 := by
  simp only [afterA2, MD4StepWork55.bind_inverse, preparedPrefix_inverse, write_inverse]

def afterD2 (block : Block) : Report :=
  writeTarget block ⟨5, by decide⟩ 5 0 (fun raw first _second => MD4FirstLowGuards55.d2Target raw first)

private theorem afterD2_result (block : Block) :
    (afterD2 block).value = MD4FirstLowGuards55.afterD2 block := by
  simp only [afterD2, write_result, MD4FirstLowGuards55.afterD2]

private theorem afterD2_forward (block : Block) :
    (afterD2 block).forward = 16 := by
  simp only [afterD2, write_forward]

private theorem afterD2_inverse (block : Block) :
    (afterD2 block).inverse = 1 := by
  simp only [afterD2, write_inverse]

def afterC2 (block : Block) : Report :=
  MD4StepWork55.bind (afterD2 block) (fun prior => writeTarget prior ⟨6, by decide⟩ 6 0 (fun raw first _second => MD4FirstLowGuards55.c2Target raw first))

private theorem afterC2_result (block : Block) :
    (afterC2 block).value = MD4FirstLowGuards55.afterC2 block := by
  simp only [afterC2, MD4StepWork55.bind_value, afterD2_result, write_result, MD4FirstLowGuards55.afterC2]

private theorem afterC2_forward (block : Block) :
    (afterC2 block).forward = 35 := by
  simp only [afterC2, MD4StepWork55.bind_forward, afterD2_forward, write_forward]

private theorem afterC2_inverse (block : Block) :
    (afterC2 block).inverse = 2 := by
  simp only [afterC2, MD4StepWork55.bind_inverse, afterD2_inverse, write_inverse]

def preparedLow (block : Block) : Report :=
  MD4StepWork55.bind (afterC2 block) (fun prior => writeTarget prior ⟨7, by decide⟩ 7 0 (fun raw first _second => MD4FirstLowGuards55.b2Target raw first))

private theorem preparedLow_result (block : Block) :
    (preparedLow block).value = MD4FirstLowGuards55.preparedLow block := by
  simp only [preparedLow, MD4StepWork55.bind_value, afterC2_result, write_result, MD4FirstLowGuards55.preparedLow]

private theorem preparedLow_forward (block : Block) :
    (preparedLow block).forward = 57 := by
  simp only [preparedLow, MD4StepWork55.bind_forward, afterC2_forward, write_forward]

private theorem preparedLow_inverse (block : Block) :
    (preparedLow block).inverse = 3 := by
  simp only [preparedLow, MD4StepWork55.bind_inverse, afterC2_inverse, write_inverse]

def firstEight (block : Block) : Report :=
  MD4StepWork55.bind (afterA2 block) preparedLow

private theorem firstEight_result (block : Block) :
    (firstEight block).value = MD4FirstLowGuards55.firstEight block := by
  simp only [firstEight, MD4StepWork55.bind_value, afterA2_result, preparedLow_result, MD4FirstLowGuards55.firstEight]

private theorem firstEight_forward (block : Block) :
    (firstEight block).forward = 89 := by
  simp only [firstEight, MD4StepWork55.bind_forward, afterA2_forward, preparedLow_forward]

private theorem firstEight_inverse (block : Block) :
    (firstEight block).inverse = 8 := by
  simp only [firstEight, MD4StepWork55.bind_inverse, afterA2_inverse, preparedLow_inverse]

def afterA3 (block : Block) : Report :=
  writeTarget block ⟨8, by decide⟩ 8 0 (fun raw first _second => MD4FirstMiddle55.a3Target raw first)

private theorem afterA3_result (block : Block) :
    (afterA3 block).value = MD4FirstMiddle55.afterA3 block := by
  simp only [afterA3, write_result, MD4FirstMiddle55.afterA3]

private theorem afterA3_forward (block : Block) :
    (afterA3 block).forward = 25 := by
  simp only [afterA3, write_forward]

private theorem afterA3_inverse (block : Block) :
    (afterA3 block).inverse = 1 := by
  simp only [afterA3, write_inverse]

def afterD3 (block : Block) : Report :=
  MD4StepWork55.bind (afterA3 block) (fun prior => writeTarget prior ⟨9, by decide⟩ 9 0 (fun raw first _second => MD4FirstMiddle55.d3Target raw first))

private theorem afterD3_result (block : Block) :
    (afterD3 block).value = MD4FirstMiddle55.afterD3 block := by
  simp only [afterD3, MD4StepWork55.bind_value, afterA3_result, write_result, MD4FirstMiddle55.afterD3]

private theorem afterD3_forward (block : Block) :
    (afterD3 block).forward = 53 := by
  simp only [afterD3, MD4StepWork55.bind_forward, afterA3_forward, write_forward]

private theorem afterD3_inverse (block : Block) :
    (afterD3 block).inverse = 2 := by
  simp only [afterD3, MD4StepWork55.bind_inverse, afterA3_inverse, write_inverse]

def firstTen (block : Block) : Report :=
  MD4StepWork55.bind (firstEight block) afterD3

private theorem firstTen_result (block : Block) :
    (firstTen block).value = MD4FirstMiddle55.firstTen block := by
  simp only [firstTen, MD4StepWork55.bind_value, firstEight_result, afterD3_result, MD4FirstMiddle55.firstTen]

private theorem firstTen_forward (block : Block) :
    (firstTen block).forward = 142 := by
  simp only [firstTen, MD4StepWork55.bind_forward, firstEight_forward, afterD3_forward]

private theorem firstTen_inverse (block : Block) :
    (firstTen block).inverse = 10 := by
  simp only [firstTen, MD4StepWork55.bind_inverse, firstEight_inverse, afterD3_inverse]

def afterC3 (block : Block) : Report :=
  writeTarget block ⟨10, by decide⟩ 10 0 (fun raw first _second => MD4FirstMiddleTail55.c3Target raw first)

private theorem afterC3_result (block : Block) :
    (afterC3 block).value = MD4FirstMiddleTail55.afterC3 block := by
  simp only [afterC3, write_result, MD4FirstMiddleTail55.afterC3]

private theorem afterC3_forward (block : Block) :
    (afterC3 block).forward = 31 := by
  simp only [afterC3, write_forward]

private theorem afterC3_inverse (block : Block) :
    (afterC3 block).inverse = 1 := by
  simp only [afterC3, write_inverse]

def afterB3 (block : Block) : Report :=
  MD4StepWork55.bind (afterC3 block) (fun prior => writeTarget prior ⟨11, by decide⟩ 11 0 (fun raw first _second => MD4FirstMiddleTail55.b3Target raw first))

private theorem afterB3_result (block : Block) :
    (afterB3 block).value = MD4FirstMiddleTail55.afterB3 block := by
  simp only [afterB3, MD4StepWork55.bind_value, afterC3_result, write_result, MD4FirstMiddleTail55.afterB3]

private theorem afterB3_forward (block : Block) :
    (afterB3 block).forward = 65 := by
  simp only [afterB3, MD4StepWork55.bind_forward, afterC3_forward, write_forward]

private theorem afterB3_inverse (block : Block) :
    (afterB3 block).inverse = 2 := by
  simp only [afterB3, MD4StepWork55.bind_inverse, afterC3_inverse, write_inverse]

def afterA4 (block : Block) : Report :=
  MD4StepWork55.bind (afterB3 block) (fun prior => writeTarget prior ⟨12, by decide⟩ 12 0 (fun raw first _second => MD4FirstMiddleTail55.a4Target raw first))

private theorem afterA4_result (block : Block) :
    (afterA4 block).value = MD4FirstMiddleTail55.afterA4 block := by
  simp only [afterA4, MD4StepWork55.bind_value, afterB3_result, write_result, MD4FirstMiddleTail55.afterA4]

private theorem afterA4_forward (block : Block) :
    (afterA4 block).forward = 102 := by
  simp only [afterA4, MD4StepWork55.bind_forward, afterB3_forward, write_forward]

private theorem afterA4_inverse (block : Block) :
    (afterA4 block).inverse = 3 := by
  simp only [afterA4, MD4StepWork55.bind_inverse, afterB3_inverse, write_inverse]

def firstThirteen (block : Block) : Report :=
  MD4StepWork55.bind (firstTen block) afterA4

private theorem firstThirteen_result (block : Block) :
    (firstThirteen block).value = MD4FirstMiddleTail55.firstThirteen block := by
  simp only [firstThirteen, MD4StepWork55.bind_value, firstTen_result, afterA4_result, MD4FirstMiddleTail55.firstThirteen]

private theorem firstThirteen_forward (block : Block) :
    (firstThirteen block).forward = 244 := by
  simp only [firstThirteen, MD4StepWork55.bind_forward, firstTen_forward, afterA4_forward]

private theorem firstThirteen_inverse (block : Block) :
    (firstThirteen block).inverse = 13 := by
  simp only [firstThirteen, MD4StepWork55.bind_inverse, firstTen_inverse, afterA4_inverse]

def afterD4 (block : Block) : Report :=
  writeTarget block ⟨13, by decide⟩ 13 0 (fun raw first _second => MD4FirstM14Guards55.d4Target raw first)

private theorem afterD4_result (block : Block) :
    (afterD4 block).value = MD4FirstM14Guards55.afterD4 block := by
  simp only [afterD4, write_result, MD4FirstM14Guards55.afterD4]

private theorem afterD4_forward (block : Block) :
    (afterD4 block).forward = 40 := by
  simp only [afterD4, write_forward]

private theorem afterD4_inverse (block : Block) :
    (afterD4 block).inverse = 1 := by
  simp only [afterD4, write_inverse]

def afterC4 (block : Block) : Report :=
  MD4StepWork55.bind (afterD4 block) (fun prior => writeTarget prior ⟨14, by decide⟩ 14 0 (fun raw first _second => MD4FirstM14Guards55.c4Target raw first))

private theorem afterC4_result (block : Block) :
    (afterC4 block).value = MD4FirstM14Guards55.afterC4 block := by
  simp only [afterC4, MD4StepWork55.bind_value, afterD4_result, write_result, MD4FirstM14Guards55.afterC4]

private theorem afterC4_forward (block : Block) :
    (afterC4 block).forward = 83 := by
  simp only [afterC4, MD4StepWork55.bind_forward, afterD4_forward, write_forward]

private theorem afterC4_inverse (block : Block) :
    (afterC4 block).inverse = 2 := by
  simp only [afterC4, MD4StepWork55.bind_inverse, afterD4_inverse, write_inverse]

def preparedM14 (block : Block) : Report :=
  MD4StepWork55.bind (afterC4 block) (fun prior => writeTarget prior ⟨15, by decide⟩ 15 14 (fun raw first second => MD4FirstM14Guards55.b4Target raw first second))

private theorem preparedM14_result (block : Block) :
    (preparedM14 block).value = MD4FirstM14Guards55.preparedM14 block := by
  simp only [preparedM14, MD4StepWork55.bind_value, afterC4_result, write_result, MD4FirstM14Guards55.preparedM14]

private theorem preparedM14_forward (block : Block) :
    (preparedM14 block).forward = 143 := by
  simp only [preparedM14, MD4StepWork55.bind_forward, afterC4_forward, write_forward]

private theorem preparedM14_inverse (block : Block) :
    (preparedM14 block).inverse = 3 := by
  simp only [preparedM14, MD4StepWork55.bind_inverse, afterC4_inverse, write_inverse]

def firstRoundSource (block : Block) : Report :=
  MD4StepWork55.bind (firstThirteen block) preparedM14

private theorem firstRoundSource_result (block : Block) :
    (firstRoundSource block).value = MD4FirstMiddleTail55.firstRoundSource block := by
  simp only [firstRoundSource, MD4StepWork55.bind_value, firstThirteen_result, preparedM14_result, MD4FirstMiddleTail55.firstRoundSource]

private theorem firstRoundSource_forward (block : Block) :
    (firstRoundSource block).forward = 387 := by
  simp only [firstRoundSource, MD4StepWork55.bind_forward, firstThirteen_forward, preparedM14_forward]

private theorem firstRoundSource_inverse (block : Block) :
    (firstRoundSource block).inverse = 16 := by
  simp only [firstRoundSource, MD4StepWork55.bind_inverse, firstThirteen_inverse, preparedM14_inverse]

theorem first_round_result (block : Block) :
    (firstRoundSource block).value = MD4FirstMiddleTail55.firstRoundSource block :=
  firstRoundSource_result block

theorem first_round_forward (block : Block) : (firstRoundSource block).forward = 387 :=
  firstRoundSource_forward block

theorem first_round_inverse (block : Block) : (firstRoundSource block).inverse = 16 :=
  firstRoundSource_inverse block

theorem first_round_unit_steps (block : Block) :
    (firstRoundSource block).forward + (firstRoundSource block).inverse = 403 := by
  rw [first_round_forward, first_round_inverse]

theorem first_round_price (block : Block) (forwardPrice inversePrice : Nat) :
    MD4StepWork55.price forwardPrice inversePrice (firstRoundSource block) =
      forwardPrice * 387 + inversePrice * 16 :=
  MD4StepWork55.price_of_exact_counts _ _ _ (first_round_forward block)
    (first_round_inverse block) forwardPrice inversePrice

end Cryptopals.MD4FirstRoundWork55
