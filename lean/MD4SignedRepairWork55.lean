import MD4A5Work55
import MD4SkippedRepair55
import MD4D6Correction55
import MD4C6Correction55

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2500000

/-! The actual signed rotation-seven word and three skipped-output restores.
The three repair positions are derived from the supplied start index. -/
namespace Cryptopals.MD4SignedRepairWork55

open MD4ModificationCore
abbrev Word := BitVec 32
abbrev Block := Vector Word 16
abbrev Report := MD4StepWork55.Report Block

attribute [local irreducible] firstRoundPrefix forceFirstRoundStep

def signed (block : Block) (index : Fin 16) (bit : BitVec 5) : MD4StepWork55.Report Word :=
  let prior := MD4FirstRoundWork55.firstPrefix MD4.initial block index.val
  let output := forwardFirst prior.value[0] prior.value[1] prior.value[2] prior.value[3] block[index.val] 7
  let delta : Word := (1 : Word) <<< bit.toNat
  ⟨if output.getLsbD (bit + 7).toNat then block[index.val] - delta else block[index.val] + delta,
    prior.forward + 1, prior.inverse⟩

attribute [local irreducible] signed

theorem signed_result (block : Block) (index : Fin 16) (bit : BitVec 5) :
    (signed block index bit).value = MD4A6Correction55.signedFirstWord
      (firstRoundPrefix MD4.initial block index.val) block[index.val] bit := by
  simp only [signed, MD4FirstRoundWork55.prefix_result, MD4A6Correction55.signedFirstWord]

theorem signed_forward (block : Block) (index : Fin 16) (bit : BitVec 5) :
    (signed block index bit).forward = index.val + 1 := by
  simp only [signed, MD4FirstRoundWork55.prefix_forward]

theorem signed_inverse (block : Block) (index : Fin 16) (bit : BitVec 5) :
    (signed block index bit).inverse = 0 := by
  simp only [signed, MD4FirstRoundWork55.prefix_inverse]

def indices (start : Fin 12) : List (Fin 16) :=
  [⟨start.val + 1, by omega⟩, ⟨start.val + 2, by omega⟩, ⟨start.val + 4, by omega⟩]

def repair (block : Block) (start : Fin 12) (word : Word) : Report :=
  MD4StepLoops55.fold (MD4A5Work55.restoreTarget MD4.initial block)
    (rewriteWord block ⟨0, by decide⟩ ⟨start.val, by omega⟩ word) (indices start)

attribute [local irreducible] repair

theorem repair_result (block : Block) (start : Fin 12) (word : Word) :
    (repair block start word).value = MD4SkippedRepair55.repairSkipped block start word := by
  unfold repair
  rw [MD4StepLoops55.fold_result (MD4A5Work55.restoreTarget MD4.initial block)
    (fun current index => forceFirstRoundStep MD4.initial current index
      (firstRoundPrefix MD4.initial block (index.val + 1))[1])
    (MD4A5Work55.restore_result MD4.initial block)]
  rfl

theorem repair_forward (block : Block) (start : Fin 12) (word : Word) :
    (repair block start word).forward ≤ 6 * start.val + 17 := by
  unfold repair
  have bounded := MD4StepLoops55.fold_forward (MD4A5Work55.restoreTarget MD4.initial block)
    (fun index => 2 * index.val + 1)
    (fun current index => (MD4A5Work55.restore_forward MD4.initial block current index).le)
    (rewriteWord block ⟨0, by decide⟩ ⟨start.val, by omega⟩ word) (indices start)
  simp only [indices, List.map_cons, List.map_nil, List.sum_cons, List.sum_nil] at bounded
  exact Nat.le_trans bounded (by omega)

theorem repair_inverse (block : Block) (start : Fin 12) (word : Word) : (repair block start word).inverse ≤ 3 := by
  unfold repair
  exact MD4StepLoops55.fold_inverse (MD4A5Work55.restoreTarget MD4.initial block) (fun _ => 1)
    (fun current index => (MD4A5Work55.restore_inverse MD4.initial block current index).le)
    _ (indices start)

def edit (block : Block) (start : Fin 12) (bit : BitVec 5) : Report :=
  MD4StepWork55.bind (signed block ⟨start.val, by omega⟩ bit) (repair block start)

attribute [local irreducible] edit

theorem edit_forward (block : Block) (start : Fin 12) (bit : BitVec 5) :
    (edit block start bit).forward ≤ 7 * start.val + 18 := by
  have bounded := repair_forward block start (signed block ⟨start.val, by omega⟩ bit).value
  simp only [edit, MD4StepWork55.bind_forward, signed_forward]
  omega

theorem edit_inverse (block : Block) (start : Fin 12) (bit : BitVec 5) : (edit block start bit).inverse ≤ 3 := by
  simpa only [edit, MD4StepWork55.bind_inverse, signed_inverse, Nat.zero_add] using
    repair_inverse block start (signed block ⟨start.val, by omega⟩ bit).value

theorem a6_result (block : Block) (bit : BitVec 5) :
    (edit block ⟨1, by decide⟩ bit).value = MD4A6Correction55.naitoSignedA6Candidate block bit := by
  simp only [edit, MD4StepWork55.bind_value, signed_result, repair_result,
    MD4A6Correction55.naitoSignedA6Candidate, MD4A6Correction55.signedM1,
    MD4A6Correction55.repairM1ForA6, MD4A6Correction55.afterM3,
    MD4SkippedRepair55.repairSkipped, MD4SkippedRepair55.afterSecond]

theorem d6_result (block : Block) :
    (edit block ⟨5, by decide⟩ 23).value = MD4D6Correction55.naitoSignedD6Candidate block := by
  simp only [edit, MD4StepWork55.bind_value, signed_result, repair_result,
    MD4D6Correction55.naitoSignedD6Candidate, MD4D6Correction55.signedM5, MD4D6Correction55.repairM5ForD6]

theorem c6_result (block : Block) (bit : BitVec 5) :
    (edit block ⟨9, by decide⟩ bit).value = MD4C6Correction55.naitoSignedC6Candidate block bit := by
  simp only [edit, MD4StepWork55.bind_value, signed_result, repair_result,
    MD4C6Correction55.naitoSignedC6Candidate, MD4C6Correction55.signedM9, MD4C6Correction55.repairM9ForC6]

end Cryptopals.MD4SignedRepairWork55
