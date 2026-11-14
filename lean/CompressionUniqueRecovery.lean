import CompressionSeparation

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CompressionUniqueRecovery

open CompressionBeam CompressionMinima CompressionSeparation

variable {σ : Type} [LinearOrder σ]

def letterAt (target : Word) (depth : Nat) : Byte := target[depth]?.getD 0

def UniqueNext (score : Word → σ) (alphabet target : Word) : Prop :=
  ∀ depth < target.length, ∀ letter ∈ alphabet, letter ≠ letterAt target depth →
    score (target.take (depth + 1)) < score (target.take depth ++ [letter])

theorem target_next (target : Word) (depth : Nat) (within : depth < target.length) :
    target.take (depth + 1) = target.take depth ++ [letterAt target depth] := by
  simpa only [letterAt, List.getElem?_eq_getElem within, Option.getD_some] using
    List.take_succ_eq_append_getElem within

theorem next_letter_present (alphabet target : Word) (depth : Nat)
    (included : ∀ letter ∈ target, letter ∈ alphabet) (within : depth < target.length) :
    letterAt target depth ∈ alphabet := by
  simp only [letterAt, List.getElem?_eq_getElem within, Option.getD_some]
  exact included _ (List.getElem_mem within)

theorem extension_singleton (alphabet prior : Word) :
    extend alphabet [prior] = alphabet.map (fun letter => prior ++ [letter]) := by
  simp [extend]

theorem singleton_step (score : Word → σ) (cap : Nat) (alphabet target : Word) (depth : Nat)
    (positive : 0 < cap) (nodup : alphabet.Nodup)
    (included : ∀ letter ∈ target, letter ∈ alphabet) (within : depth < target.length)
    (unique : UniqueNext score alphabet target) :
    step score cap alphabet [target.take depth] = [target.take (depth + 1)] := by
  have next := target_next target depth within
  have letter := next_letter_present alphabet target depth included within
  change reference score cap (extend alphabet [target.take depth]) = _
  apply unique_best_reference score cap _ _ positive
  · rw [extension_singleton]
    exact nodup.map (fun left right same => by simpa using same)
  · rw [extension_singleton, next]
    exact List.mem_map.mpr ⟨letterAt target depth, letter, rfl⟩
  · intro word present different
    rw [extension_singleton] at present
    obtain ⟨candidate, member, same⟩ := List.mem_map.mp present
    have unequal : candidate ≠ letterAt target depth := by
      intro equal
      apply different
      rw [← same, equal, ← next]
    rw [← same]
    exact unique depth within candidate member unequal

theorem every_singleton_prefix (score : Word → σ) (cap : Nat) (alphabet target : Word)
    (positive : 0 < cap) (nodup : alphabet.Nodup)
    (included : ∀ letter ∈ target, letter ∈ alphabet) (unique : UniqueNext score alphabet target)
    (depth : Nat) (within : depth ≤ target.length) :
    run score cap alphabet depth = [target.take depth] := by
  induction depth with
  | zero => simp [run, runFrom]
  | succ depth ih =>
      rw [run_succ, ih (by omega)]
      exact singleton_step score cap alphabet target depth positive nodup included (by omega) unique

theorem unique_recovers (score : Word → σ) (cap : Nat) (alphabet target : Word)
    (positive : 0 < cap) (nodup : alphabet.Nodup) (nonempty : 0 < target.length)
    (included : ∀ letter ∈ target, letter ∈ alphabet) (unique : UniqueNext score alphabet target) :
    recover score cap alphabet target.length = some target := by
  apply (recover_success_iff score cap alphabet target.length target).mpr
  refine ⟨nonempty, ?_⟩
  simpa only [List.take_length] using
    every_singleton_prefix score cap alphabet target positive nodup included unique target.length (by omega)

/-- The certificate records a first-occurrence split; score correctness is
proved separately, without evaluating the compressor again in the kernel. -/
def stageAt (score : Word → σ) (alphabet target : Word) (depth : Nat) : StageCertificate σ :=
  let items := extend alphabet [target.take depth]
  let next := target.take (depth + 1)
  let position := items.idxOf next
  ⟨items.take position, items.drop (position + 1), score next⟩

theorem checked_unique_stage (score : Word → σ) (cap : Nat) (alphabet target : Word) (depth : Nat)
    (positive : 0 < cap) (included : ∀ letter ∈ target, letter ∈ alphabet)
    (within : depth < target.length) (unique : UniqueNext score alphabet target) :
    checkStage score cap alphabet [target.take depth] (target.take (depth + 1))
      (stageAt score alphabet target depth) = true := by
  let items := extend alphabet [target.take depth]
  let next := target.take (depth + 1)
  have present : next ∈ items := by
    change target.take (depth + 1) ∈ items
    rw [show items = alphabet.map (fun letter => target.take depth ++ [letter]) from
      extension_singleton alphabet (target.take depth), target_next target depth within]
    exact List.mem_map.mpr ⟨letterAt target depth,
      next_letter_present alphabet target depth included within, rfl⟩
  have better : ∀ word ∈ items, word ≠ next → score next < score word := by
    intro word member different
    rw [show items = alphabet.map (fun letter => target.take depth ++ [letter]) from
      extension_singleton alphabet (target.take depth)] at member
    obtain ⟨candidate, member, same⟩ := List.mem_map.mp member
    have unequal : candidate ≠ letterAt target depth := by
      intro equal
      apply different
      rw [← same, equal]
      exact (target_next target depth within).symm
    rw [← same]
    exact unique depth within candidate member unequal
  have position := List.idxOf_lt_length_of_mem present
  have split : items = items.take (items.idxOf next) ++ next :: items.drop (items.idxOf next + 1) := by
    have partition := List.take_append_drop (items.idxOf next) items
    rw [List.drop_eq_getElem_cons position, List.getElem_idxOf position] at partition
    exact partition.symm
  have missing : next ∉ items.take (items.idxOf next) := by
    intro earlier
    have impossible := (List.mem_take_iff_idxOf_lt present).mp earlier
    exact Nat.lt_irrefl _ impossible
  have minimum : ∀ word ∈ items, score next ≤ score word := by
    intro word member
    by_cases same : word = next
    · simp [same]
    · exact le_of_lt (better word member same)
  have empty : atScore score (score next) (items.take (items.idxOf next)) = [] := by
    apply List.filter_eq_nil_iff.mpr
    intro word member accepted
    have same : score word = score next := of_decide_eq_true accepted
    have different : word ≠ next := by intro equal; subst word; exact missing member
    have impossible := better word (List.mem_of_mem_take member) different
    rw [same] at impossible
    exact lt_irrefl _ impossible
  change decide (items = items.take (items.idxOf next) ++ next :: items.drop (items.idxOf next + 1) ∧
    next ∉ items.take (items.idxOf next) ∧ score next = score next ∧
    (∀ word ∈ items, score next ≤ score word) ∧
    (atScore score (score next) (items.take (items.idxOf next))).length < cap) = true
  apply decide_eq_true
  exact ⟨split, missing, rfl, minimum, by simpa only [empty, List.length_nil] using positive⟩

def certificatesFrom (score : Word → σ) (alphabet target : Word) : Nat → Nat → List (StageCertificate σ)
  | _, 0 => []
  | depth, count + 1 => stageAt score alphabet target depth ::
      certificatesFrom score alphabet target (depth + 1) count

theorem checked_unique_trace (score : Word → σ) (cap : Nat) (alphabet target : Word)
    (positive : 0 < cap) (nodup : alphabet.Nodup)
    (included : ∀ letter ∈ target, letter ∈ alphabet) (unique : UniqueNext score alphabet target)
    (depth count : Nat) (complete : depth + count = target.length) :
    checkTrace score cap alphabet target depth [target.take depth]
      (certificatesFrom score alphabet target depth count) = true := by
  induction count generalizing depth with
  | zero => simp only [certificatesFrom, checkTrace, List.length_singleton, Nat.add_zero] at *; simp [complete]
  | succ count ih =>
      have within : depth < target.length := by omega
      have stage := checked_unique_stage score cap alphabet target depth positive included within unique
      have next := singleton_step score cap alphabet target depth positive nodup included within unique
      have tail := ih (depth + 1) (by omega)
      simp only [certificatesFrom, checkTrace, within, ite_true, stage, Bool.true_and, next]
      exact tail

theorem concrete_certificate_accepted (score : Word → σ) (cap : Nat) (alphabet target : Word)
    (positive : 0 < cap) (nodup : alphabet.Nodup) (nonempty : 0 < target.length)
    (included : ∀ letter ∈ target, letter ∈ alphabet) (unique : UniqueNext score alphabet target) :
    checkCertificate score cap alphabet target (certificatesFrom score alphabet target 0 target.length) = true := by
  have trace := checked_unique_trace score cap alphabet target positive nodup included unique 0 target.length (by omega)
  simpa only [checkCertificate, List.take_zero, decide_eq_true nonempty, Bool.true_and] using trace

end Cryptopals.CompressionUniqueRecovery
