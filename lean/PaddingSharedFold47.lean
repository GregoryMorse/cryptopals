import PaddingSharedReadout47
import Mathlib.Data.List.FinRange

set_option autoImplicit false

namespace Cryptopals.PaddingSharedFold47

open UniformBelowProduct PaddingIntervals
open PaddingSharedSamplerTail47 PaddingSharedReadout47
open PaddingCandidateBudget47

variable {population : Nat}

def blockAgrees (truth rival : Fin population) (b : Int)
    (space trials : Nat) (words : SharedBlocks space trials)
    (index : Fin (2 * trials)) : Prop :=
  ∀ value : Fin population,
    outputs population space 3 (2 * trials) words index = some value.val →
      (PrefixAccepted ((truth.val : Int) * ((value.val : Int) + 1))
        (population : Int) b ↔
       PrefixAccepted ((rival.val : Int) * ((value.val : Int) + 1))
        (population : Int) b)

noncomputable def filterBlock (truth : Fin population) (b : Int)
    (space trials : Nat) (words : SharedBlocks space trials)
    (current : Finset (Fin population)) (index : Fin (2 * trials)) :
    Finset (Fin population) := by
  classical
  exact current.filter (fun rival => blockAgrees truth rival b space trials words index)

noncomputable def orderedReadout (truth : Fin population) (b : Int)
    (space trials : Nat) (words : SharedBlocks space trials)
    (candidates : Finset (Fin population)) : Finset (Fin population) :=
  (List.finRange (2 * trials)).foldl
    (filterBlock truth b space trials words) candidates

/-- A left-to-right scan retains precisely the starting candidates that pass
every visited index. -/
theorem foldl_filter_mem (truth rival : Fin population) (b : Int)
    (space trials : Nat) (words : SharedBlocks space trials)
    (indices : List (Fin (2 * trials))) (start : Finset (Fin population)) :
    rival ∈ indices.foldl (filterBlock truth b space trials words) start ↔
      rival ∈ start ∧
        ∀ index ∈ indices, blockAgrees truth rival b space trials words index := by
  classical
  induction indices generalizing start with
  | nil => simp
  | cons head tail ih =>
      rw [List.foldl_cons, ih]
      have step : rival ∈ filterBlock truth b space trials words start head ↔
          rival ∈ start ∧ blockAgrees truth rival b space trials words head := by
        simp [filterBlock]
      rw [step]
      constructor
      · intro ⟨⟨startMember, headAgree⟩, tailAgree⟩
        refine ⟨startMember, ?_⟩
        intro index member
        rcases List.mem_cons.mp member with same | inTail
        · subst index
          exact headAgree
        · exact tailAgree index inTail
      · intro ⟨startMember, allAgree⟩
        refine ⟨⟨startMember, allAgree head (by simp)⟩, ?_⟩
        intro index member
        exact allAgree index (List.mem_cons_of_mem head member)

theorem ordered_readout_eq_all (truth : Fin population) (b : Int)
    (space trials : Nat) (words : SharedBlocks space trials)
    (candidates : Finset (Fin population)) :
    orderedReadout truth b space trials words candidates =
      retainedCandidates truth b space trials candidates words := by
  classical
  ext rival
  rw [orderedReadout, foldl_filter_mem]
  simp only [retainedCandidates, Finset.mem_filter]
  simp [blockAgrees, List.mem_finRange]

theorem ordered_readout_subset (truth : Fin population) (b : Int)
    (space trials : Nat) (words : SharedBlocks space trials)
    (candidates : Finset (Fin population)) :
    orderedReadout truth b space trials words candidates ⊆ candidates := by
  intro rival member
  exact (foldl_filter_mem truth rival b space trials words
    (List.finRange (2 * trials)) candidates).mp member |>.1

theorem ordered_visit_count (trials : Nat) :
    (List.finRange (2 * trials)).length = 2 * trials := by simp

theorem ordered_reserved_word_count (trials : Nat) :
    3 * (List.finRange (2 * trials)).length = 6 * trials := by
  rw [ordered_visit_count]
  omega

noncomputable def scanComparisons (truth : Fin population) (b : Int)
    (space trials : Nat) (words : SharedBlocks space trials) :
    List (Fin (2 * trials)) → Finset (Fin population) → Nat
  | [], _ => 0
  | head :: tail, current =>
      current.card + scanComparisons truth b space trials words tail
        (filterBlock truth b space trials words current head)

/-- If each step tests the current candidate set once, the whole ordered scan
performs no more candidate tests than visits times initial candidates. -/
theorem scan_comparisons_le (truth : Fin population) (b : Int)
    (space trials : Nat) (words : SharedBlocks space trials)
    (indices : List (Fin (2 * trials))) (start : Finset (Fin population)) :
    scanComparisons truth b space trials words indices start ≤
      indices.length * start.card := by
  classical
  induction indices generalizing start with
  | nil => simp [scanComparisons]
  | cons head tail ih =>
      have stepLe :
          (filterBlock truth b space trials words start head).card ≤ start.card := by
        exact Finset.card_filter_le _ _
      calc
        scanComparisons truth b space trials words (head :: tail) start =
            start.card + scanComparisons truth b space trials words tail
              (filterBlock truth b space trials words start head) := rfl
        _ ≤ start.card + tail.length *
              (filterBlock truth b space trials words start head).card :=
            Nat.add_le_add_left (ih _) _
        _ ≤ start.card + tail.length * start.card :=
            Nat.add_le_add_left (Nat.mul_le_mul_left _ stepLe) _
        _ = (head :: tail).length * start.card := by
            simp only [List.length_cons, Nat.succ_mul]
            omega

theorem ordered_scan_comparisons_le (truth : Fin population) (b : Int)
    (space trials : Nat) (words : SharedBlocks space trials)
    (candidates : Finset (Fin population)) :
    scanComparisons truth b space trials words (List.finRange (2 * trials))
      candidates ≤ 2 * trials * candidates.card := by
  simpa only [ordered_visit_count] using
    scan_comparisons_le truth b space trials words
      (List.finRange (2 * trials)) candidates

noncomputable def incorrectOrderedReadout (truth : Fin population) (b : Int)
    (space trials : Nat) (candidates : Finset (Fin population)) :
    Finset (SharedBlocks space trials) := by
  classical
  exact Finset.univ.filter (fun words =>
    orderedReadout truth b space trials words candidates ≠ {truth})

theorem incorrect_ordered_eq_all (truth : Fin population) (b : Int)
    (space trials : Nat) (candidates : Finset (Fin population)) :
    incorrectOrderedReadout truth b space trials candidates =
      incorrectReadout truth b space trials candidates := by
  classical
  ext words
  simp [incorrectOrderedReadout, incorrectReadout, ordered_readout_eq_all]

/-- The actual fixed-order fold inherits the finite-source failure theorem. -/
theorem incorrect_ordered_budget (truth : Fin population) (inverse b : Int)
    (space : Nat) (candidates : Finset (Fin population))
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (inverseLaw : ((truth.val : Int) * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (positive : 0 < population) (truthMember : truth ∈ candidates) :
    (incorrectOrderedReadout truth b space (candidateTrials candidates.card)
      candidates).card * 2 ^ 128 ≤
        Fintype.card (SharedBlocks space (candidateTrials candidates.card)) := by
  rw [incorrect_ordered_eq_all]
  exact incorrect_readout_budget truth inverse b space candidates largeB even
    wide byteWidth inverseLaw within half positive truthMember

end Cryptopals.PaddingSharedFold47
