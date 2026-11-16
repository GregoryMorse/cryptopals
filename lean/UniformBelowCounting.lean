import UniformBelowSource
import Rsa39FirstPrimeLaw
import CollisionUniformCounting
import Mathlib.Algebra.BigOperators.Ring.Finset

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.UniformBelowCounting
open UniformBelowSource Rsa39FirstPrimeLaw

def acceptedWord (bound space : Nat) (word : Fin space) : Bool := decide (word.val < bound)

def tableSample (bound space attempts : Nat) (words : Fin attempts → Fin space) : Sample :=
  sample bound ((List.ofFn words).map Fin.val)

theorem source_first_good (bound space : Nat) (words : List (Fin space)) :
    (sample bound (words.map Fin.val)).answer =
      (firstGood (acceptedWord bound space) words).map Fin.val := by
  induction words with
  | nil => rfl
  | cons word rest ih =>
    by_cases accepted : word.val < bound
    · simp only [List.map_cons, sample, firstGood, acceptedWord, accepted,
        decide_true, ite_true, Option.map_some]
    · simp only [List.map_cons, sample, firstGood, acceptedWord, accepted,
        decide_false, ite_false]
      exact ih

theorem table_words_le (bound space attempts : Nat) (words : Fin attempts → Fin space) :
    (tableSample bound space attempts words).used ≤ attempts := by
  simpa only [tableSample, List.length_map, List.length_ofFn] using
    used_le bound ((List.ofFn words).map Fin.val)

theorem table_none_uses_all (bound space attempts : Nat) (words : Fin attempts → Fin space)
    (absent : (tableSample bound space attempts words).answer = none) :
    (tableSample bound space attempts words).used = attempts := by
  simpa only [tableSample, List.length_map, List.length_ofFn] using
    none_uses_all bound ((List.ofFn words).map Fin.val) absent

def embed (bound space : Nat) (within : bound ≤ space) (value : Fin bound) : Fin space :=
  ⟨value.val, Nat.lt_of_lt_of_le value.isLt within⟩

theorem table_some_iff (bound space attempts : Nat) (within : bound ≤ space)
    (words : Fin attempts → Fin space) (value : Fin bound) :
    (tableSample bound space attempts words).answer = some value.val ↔
      firstGood (acceptedWord bound space) (List.ofFn words) = some (embed bound space within value) := by
  unfold tableSample
  rw [source_first_good]
  cases result : firstGood (acceptedWord bound space) (List.ofFn words) with
  | none => simp
  | some word =>
    simp only [Option.map_some, Option.some.injEq]
    change word.val = (embed bound space within value).val ↔ word = embed bound space within value
    exact Fin.ext_iff.symm

noncomputable def valueEvent (bound space attempts : Nat) (value : Fin bound) :
    Finset (Fin attempts → Fin space) := by
  classical
  exact Finset.univ.filter (fun words => (tableSample bound space attempts words).answer = some value.val)

noncomputable def succeeded (bound space attempts : Nat) : Finset (Fin attempts → Fin space) := by
  classical
  exact Finset.univ.filter (fun words => (tableSample bound space attempts words).answer ≠ none)

noncomputable def exhausted (bound space attempts : Nat) : Finset (Fin attempts → Fin space) := by
  classical
  exact Finset.univ.filter (fun words => (tableSample bound space attempts words).answer = none)

theorem value_event_eq (bound space attempts : Nat) (within : bound ≤ space) (value : Fin bound) :
    valueEvent bound space attempts value =
      outputEvent (acceptedWord bound space) attempts (embed bound space within value) := by
  classical
  ext words
  simp only [valueEvent, outputEvent, Finset.mem_filter, Finset.mem_univ, true_and]
  exact table_some_iff bound space attempts within words value

theorem accepted_words_card (bound space : Nat) (within : bound ≤ space) :
    (goodValues (acceptedWord bound space)).card = bound := by
  simp only [goodValues, acceptedWord, decide_eq_true_eq]
  rw [← Fintype.card_subtype]
  exact Fintype.card_fin_lt_of_le within

noncomputable def multiplicity (bound space attempts : Nat) (positive : 0 < bound) : Nat :=
  (valueEvent bound space attempts ⟨0, positive⟩).card

theorem value_event_card (bound space attempts : Nat) (within : bound ≤ space)
    (positive : 0 < bound) (value : Fin bound) :
    (valueEvent bound space attempts value).card = multiplicity bound space attempts positive := by
  classical
  unfold multiplicity
  rw [value_event_eq bound space attempts within value,
    value_event_eq bound space attempts within ⟨0, positive⟩]
  apply all_good_outputs_equiprobable
  · simp only [acceptedWord, embed, value.isLt, decide_true]
  · simp only [acceptedWord, embed, positive, decide_true]

theorem success_event_eq (bound space attempts : Nat) :
    succeeded bound space attempts = successEvent (acceptedWord bound space) attempts := by
  classical
  ext words
  simp only [succeeded, successEvent, Finset.mem_filter, Finset.mem_univ, true_and,
    tableSample, source_first_good]
  cases result : firstGood (acceptedWord bound space) (List.ofFn words) <;> simp

theorem success_count (bound space attempts : Nat) (within : bound ≤ space) (positive : 0 < bound) :
    (succeeded bound space attempts).card = bound * multiplicity bound space attempts positive := by
  classical
  rw [success_event_eq]
  let anchor := embed bound space within ⟨0, positive⟩
  have goodAnchor : acceptedWord bound space anchor = true := by
    simpa only [acceptedWord, anchor, embed, decide_eq_true_eq] using positive
  rw [successEvent_card _ attempts anchor goodAnchor, accepted_words_card bound space within]
  unfold multiplicity
  rw [value_event_eq bound space attempts within ⟨0, positive⟩]

theorem table_none_iff (bound space attempts : Nat) (words : Fin attempts → Fin space) :
    (tableSample bound space attempts words).answer = none ↔
      ∀ index, bound ≤ (words index).val := by
  rw [tableSample, none_iff_all_rejected]
  constructor
  · intro allRejected index
    exact allRejected (words index).val
      (List.mem_map.mpr ⟨words index, List.mem_ofFn.mpr ⟨index, rfl⟩, rfl⟩)
  · intro allRejected word member
    obtain ⟨raw, rawMember, rfl⟩ := List.mem_map.mp member
    obtain ⟨index, rfl⟩ := List.mem_ofFn.mp rawMember
    exact allRejected index

theorem exhaustion_count (bound space attempts : Nat) (within : bound ≤ space) :
    (exhausted bound space attempts).card = (space - bound) ^ attempts := by
  classical
  have same : exhausted bound space attempts =
      (Finset.univ : Finset (Fin attempts → Fin space)).filter
        (fun words => ∀ index, words index ∉ goodValues (acceptedWord bound space)) := by
    ext words
    simp only [exhausted, Finset.mem_filter, Finset.mem_univ, true_and, table_none_iff]
    simp only [goodValues, Finset.mem_filter, Finset.mem_univ, true_and,
      acceptedWord, decide_eq_true_eq, not_lt]
  rw [same, ← Fintype.card_subtype, CollisionUniformCounting.avoidance_count,
    accepted_words_card bound space within]

theorem source_partition (bound space attempts : Nat) :
    (exhausted bound space attempts).card + (succeeded bound space attempts).card = space ^ attempts := by
  classical
  simpa only [exhausted, succeeded, Finset.card_univ, Fintype.card_fun, Fintype.card_fin] using
    Finset.card_filter_add_card_filter_not
      (s := (Finset.univ : Finset (Fin attempts → Fin space)))
      (p := fun words => (tableSample bound space attempts words).answer = none)

theorem source_mass (bound space attempts : Nat) (within : bound ≤ space) (positive : 0 < bound) :
    (space - bound) ^ attempts + bound * multiplicity bound space attempts positive = space ^ attempts := by
  have partition := source_partition bound space attempts
  rwa [exhaustion_count bound space attempts within, success_count bound space attempts within positive] at partition

end Cryptopals.UniformBelowCounting
