import PaddingSharedFold47

set_option autoImplicit false

namespace Cryptopals.PaddingSharedStreaming47

open UniformBelowSource UniformBelowProduct PaddingIntervals
open PaddingSharedSamplerTail47 PaddingSharedFold47
open PaddingSharedReadout47 PaddingCandidateBudget47

variable {population : Nat}

/-- A state transition consumes one sampler answer. It needs only the current
candidate set and the present answer; the raw source array is absent. -/
noncomputable def consumeAnswer (truth : Fin population) (b : Int)
    (current : Finset (Fin population)) (answer : Option Nat) :
    Finset (Fin population) := by
  classical
  match answer with
  | none => exact current
  | some value =>
      exact current.filter (fun rival =>
        (PrefixAccepted ((truth.val : Int) * ((value : Int) + 1))
          (population : Int) b ↔
         PrefixAccepted ((rival.val : Int) * ((value : Int) + 1))
          (population : Int) b))

noncomputable def consumeStream (truth : Fin population) (b : Int)
    (current : Finset (Fin population)) (answers : List (Option Nat)) :
    Finset (Fin population) :=
  answers.foldl (consumeAnswer truth b) current

theorem consume_answer_subset (truth : Fin population) (b : Int)
    (current : Finset (Fin population)) (answer : Option Nat) :
    consumeAnswer truth b current answer ⊆ current := by
  classical
  cases answer with
  | none => exact Finset.Subset.rfl
  | some _ => exact Finset.filter_subset _ _

theorem consume_stream_subset (truth : Fin population) (b : Int)
    (current : Finset (Fin population)) (answers : List (Option Nat)) :
    consumeStream truth b current answers ⊆ current := by
  induction answers generalizing current with
  | nil => exact Finset.Subset.rfl
  | cons head tail ih =>
      change consumeStream truth b (consumeAnswer truth b current head) tail ⊆
        current
      exact (ih _).trans (consume_answer_subset truth b current head)

theorem consume_stream_card_le (truth : Fin population) (b : Int)
    (current : Finset (Fin population)) (answers : List (Option Nat)) :
    (consumeStream truth b current answers).card ≤ current.card :=
  Finset.card_le_card (consume_stream_subset truth b current answers)

def sourceAnswers (space trials : Nat) (words : SharedBlocks space trials)
    (population : Nat) : List (Option Nat) :=
  (List.finRange (2 * trials)).map
    (outputs population space 3 (2 * trials) words)

theorem source_answers_length (space trials : Nat)
    (words : SharedBlocks space trials) (population : Nat) :
    (sourceAnswers space trials words population).length = 2 * trials := by
  simp [sourceAnswers]

theorem consume_answer_eq_filter_block (truth : Fin population) (b : Int)
    (space trials : Nat) (words : SharedBlocks space trials)
    (current : Finset (Fin population)) (index : Fin (2 * trials)) :
    consumeAnswer truth b current
        (outputs population space 3 (2 * trials) words index) =
      filterBlock truth b space trials words current index := by
  classical
  cases found : outputs population space 3 (2 * trials) words index with
  | none =>
      ext rival
      simp [consumeAnswer, filterBlock, blockAgrees, found]
  | some value =>
      have range : value < population :=
        answer_in_range population ((List.ofFn (words index)).map Fin.val)
          value found
      ext rival
      simp only [consumeAnswer, filterBlock, Finset.mem_filter]
      constructor
      · intro ⟨member, agrees⟩
        refine ⟨member, ?_⟩
        intro chosen chosenOutput
        have equalValue : chosen.val = value := by
          simpa only [found, Option.some.injEq] using chosenOutput.symm
        simpa only [equalValue] using agrees
      · intro ⟨member, allAgree⟩
        refine ⟨member, ?_⟩
        exact allAgree ⟨value, range⟩ found

/-- The online state transition over source answers is extensionally the same
as the checked ordered all-block readout. -/
theorem consume_stream_eq_ordered (truth : Fin population) (b : Int)
    (space trials : Nat) (words : SharedBlocks space trials)
    (candidates : Finset (Fin population)) :
    consumeStream truth b candidates (sourceAnswers space trials words population) =
      orderedReadout truth b space trials words candidates := by
  classical
  have foldMap (indices : List (Fin (2 * trials)))
      (current : Finset (Fin population)) :
      consumeStream truth b current
          (indices.map (outputs population space 3 (2 * trials) words)) =
        indices.foldl (filterBlock truth b space trials words) current := by
    induction indices generalizing current with
    | nil => rfl
    | cons head tail ih =>
        simp only [List.map_cons, consumeStream, List.foldl_cons]
        rw [consume_answer_eq_filter_block]
        exact ih (filterBlock truth b space trials words current head)
  exact foldMap (List.finRange (2 * trials)) candidates

theorem consume_stream_eq_all (truth : Fin population) (b : Int)
    (space trials : Nat) (words : SharedBlocks space trials)
    (candidates : Finset (Fin population)) :
    consumeStream truth b candidates (sourceAnswers space trials words population) =
      retainedCandidates truth b space trials candidates words := by
  rw [consume_stream_eq_ordered, ordered_readout_eq_all]

noncomputable def incorrectStreamReadout (truth : Fin population) (b : Int)
    (space trials : Nat) (candidates : Finset (Fin population)) :
    Finset (SharedBlocks space trials) := by
  classical
  exact Finset.univ.filter (fun words =>
    consumeStream truth b candidates (sourceAnswers space trials words population) ≠
      {truth})

theorem incorrect_stream_eq_ordered (truth : Fin population) (b : Int)
    (space trials : Nat) (candidates : Finset (Fin population)) :
    incorrectStreamReadout truth b space trials candidates =
      incorrectOrderedReadout truth b space trials candidates := by
  classical
  ext words
  simp [incorrectStreamReadout, incorrectOrderedReadout, consume_stream_eq_ordered]

/-- The state-only online readout inherits the full finite-source bound. -/
theorem incorrect_stream_budget (truth : Fin population) (inverse b : Int)
    (space : Nat) (candidates : Finset (Fin population))
    (largeB : 2 ≤ b) (even : b % 2 = 0)
    (wide : 6 * b ≤ (population : Int))
    (byteWidth : (population : Int) < 65536 * b)
    (inverseLaw : ((truth.val : Int) * inverse) % (population : Int) = 1)
    (within : population ≤ space) (half : space ≤ 2 * population)
    (positive : 0 < population) (truthMember : truth ∈ candidates) :
    (incorrectStreamReadout truth b space (candidateTrials candidates.card)
      candidates).card * 2 ^ 128 ≤
        Fintype.card (SharedBlocks space (candidateTrials candidates.card)) := by
  rw [incorrect_stream_eq_ordered]
  exact incorrect_ordered_budget truth inverse b space candidates largeB even
    wide byteWidth inverseLaw within half positive truthMember

end Cryptopals.PaddingSharedStreaming47
