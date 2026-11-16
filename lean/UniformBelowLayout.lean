import UniformBelowTransfer
import Mathlib.Logic.Equiv.Fin.Basic

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.UniformBelowLayout
open UniformBelowCounting UniformBelowProduct UniformBelowTransfer

/-- A concrete, disjoint block layout in one finite entropy-word prefix. -/
def sourceIndex (attempts requests : Nat) (request : Fin requests) (attempt : Fin attempts) :
    Fin (requests * attempts) := finProdFinEquiv (request, attempt)

theorem source_index_value (attempts requests : Nat) (request : Fin requests) (attempt : Fin attempts) :
    (sourceIndex attempts requests request attempt).val = request.val * attempts + attempt.val := by
  simp only [sourceIndex, finProdFinEquiv, Equiv.coe_fn_mk]
  ac_rfl

theorem source_index_unique (attempts requests : Nat) (first second : Fin requests)
    (left right : Fin attempts)
    (same : sourceIndex attempts requests first left = sourceIndex attempts requests second right) :
    first = second ∧ left = right := by
  have pair := finProdFinEquiv.injective same
  exact Prod.mk.inj pair

theorem blocks_disjoint (attempts requests : Nat) (first second : Fin requests)
    (different : first ≠ second) (left right : Fin attempts) :
    sourceIndex attempts requests first left ≠ sourceIndex attempts requests second right := by
  intro same
  exact different (source_index_unique attempts requests first second left right same).1

theorem source_index_bounded (attempts requests : Nat) (request : Fin requests) (attempt : Fin attempts) :
    request.val * attempts + attempt.val < requests * attempts := by
  rw [← source_index_value attempts requests request attempt]
  exact (sourceIndex attempts requests request attempt).isLt

def blockEquiv (space attempts requests : Nat) :
    (Fin (requests * attempts) → Fin space) ≃ Tables space attempts requests :=
  (Equiv.arrowCongr finProdFinEquiv.symm (Equiv.refl (Fin space))).trans
    (Equiv.curry (Fin requests) (Fin attempts) (Fin space))

theorem block_equiv_apply (space attempts requests : Nat)
    (words : Fin (requests * attempts) → Fin space) (request : Fin requests) (attempt : Fin attempts) :
    blockEquiv space attempts requests words request attempt =
      words (sourceIndex attempts requests request attempt) := rfl

/-- Sequential request numbers reserve exactly M words each. Early acceptance
    discards the rest of that block; no stopped-offset independence is assumed. -/
def streamOutputs (bound space attempts requests : Nat)
    (words : Fin (requests * attempts) → Fin space) : Fin requests → Option Nat :=
  outputs bound space attempts requests (blockEquiv space attempts requests words)

theorem stream_outputs_source (bound space attempts requests : Nat)
    (words : Fin (requests * attempts) → Fin space) (request : Fin requests) :
    streamOutputs bound space attempts requests words request =
      (tableSample bound space attempts
        (fun attempt => words (sourceIndex attempts requests request attempt))).answer := rfl

noncomputable def streamEvent (space attempts requests : Nat)
    (event : Finset (Tables space attempts requests)) :
    Finset (Fin (requests * attempts) → Fin space) := by
  classical
  exact Finset.univ.filter (fun words => blockEquiv space attempts requests words ∈ event)

theorem stream_event_card (space attempts requests : Nat)
    (event : Finset (Tables space attempts requests)) :
    (streamEvent space attempts requests event).card = event.card := by
  classical
  apply Finset.card_bij (fun words _ => blockEquiv space attempts requests words)
  · intro words member
    exact (Finset.mem_filter.mp member).2
  · intro first _ second _ same
    exact (blockEquiv space attempts requests).injective same
  · intro table member
    refine ⟨(blockEquiv space attempts requests).symm table, ?_, ?_⟩
    · simpa only [streamEvent, Finset.mem_filter, Finset.mem_univ, true_and, Equiv.apply_symm_apply] using member
    · exact Equiv.apply_symm_apply _ _

theorem stream_failure_mem (bound space attempts requests : Nat)
    (words : Fin (requests * attempts) → Fin space) :
    words ∈ streamEvent space attempts requests (anyFailure bound space attempts requests) ↔
      ∃ request, streamOutputs bound space attempts requests words request = none := by
  classical
  simp only [streamEvent, Finset.mem_filter, Finset.mem_univ, true_and, any_failure_mem, streamOutputs]

theorem stream_selected_mem (bound space attempts requests : Nat)
    (selected : Finset (Fin requests → Fin bound)) (words : Fin (requests * attempts) → Fin space) :
    words ∈ streamEvent space attempts requests (selectedEvent bound space attempts requests selected) ↔
      ∃ values ∈ selected, ∀ request,
        streamOutputs bound space attempts requests words request = some (values request).val := by
  classical
  simp only [streamEvent, Finset.mem_filter, Finset.mem_univ, true_and, selected_event_mem, streamOutputs]

theorem whole_stream_budget (bound space attempts requests bits : Nat) (within : bound ≤ space)
    (positive : 0 < bound) (selected : Finset (Fin requests → Fin bound))
    (ideal : selected.card * 2 ^ (bits + 1) ≤ bound ^ requests)
    (single : requests * (space - bound) ^ attempts * 2 ^ (bits + 1) ≤ space ^ attempts) :
    (streamEvent space attempts requests (anyFailure bound space attempts requests ∪
      selectedEvent bound space attempts requests selected)).card * 2 ^ bits ≤
        space ^ (requests * attempts) := by
  rw [stream_event_card]
  simpa only [Nat.mul_comm requests attempts] using
    whole_budget bound space attempts requests bits within positive selected ideal single

end Cryptopals.UniformBelowLayout
