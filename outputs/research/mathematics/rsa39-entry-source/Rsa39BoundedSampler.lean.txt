import Rsa39ByteSampler
import Rsa39FirstPrimeLaw
import Mathlib.Data.Fintype.BigOperators

/-! The finite first-accepted masked-word model for the Challenge 39
256-attempt integer sampler. The raw-byte-to-mask cardinal law is in
`Rsa39ByteSampler`; independent raw blocks are an explicit OS premise. -/

namespace Cryptopals.Rsa39BoundedSampler

open Cryptopals.Rsa39SamplerMap
open Cryptopals.Rsa39ByteSampler
open Cryptopals.Rsa39FirstPrimeLaw

def maskGood (M : Nat) (word : Fin (2 * M)) : Bool := decide (word.val < M)

def rejectedWords (M : Nat) : Finset (Fin (2 * M)) :=
  Finset.univ.filter (fun word => ¬ word.val < M)

theorem rejectedWords_card (M : Nat) (hM : 0 < M) :
    (rejectedWords M).card = M := by
  have hPartition := Finset.card_filter_add_card_filter_not
    (s := (Finset.univ : Finset (Fin (2 * M))))
    (p := fun word => word.val < M)
  simp only [masked_half_acceptance_count M hM,
    Finset.card_univ, Fintype.card_fin] at hPartition
  unfold rejectedWords
  omega

theorem firstGood_none_iff_all_rejected {Candidate : Type*}
    (good : Candidate → Bool) (draws : List Candidate) :
    firstGood good draws = none ↔
      ∀ candidate ∈ draws, good candidate = false := by
  induction draws with
  | nil => simp [firstGood]
  | cons candidate rest ih =>
      by_cases h : good candidate = true
      · simp [firstGood, h]
      · have hFalse : good candidate = false := Bool.eq_false_iff.mpr h
        simp [firstGood, hFalse, ih]

def rejectedTable (M attempts : Nat) :
    Finset (Fin attempts → Fin (2 * M)) :=
  Fintype.piFinset (fun _ => rejectedWords M)

theorem rejectedTable_card (M attempts : Nat) (hM : 0 < M) :
    (rejectedTable M attempts).card = M^attempts := by
  rw [rejectedTable, Fintype.card_piFinset_const,
    rejectedWords_card M hM]

theorem firstGood_none_iff_rejectedTable (M attempts : Nat)
    (draws : Fin attempts → Fin (2 * M)) :
    firstGood (maskGood M) (List.ofFn draws) = none ↔
      draws ∈ rejectedTable M attempts := by
  rw [firstGood_none_iff_all_rejected]
  simp [rejectedTable, rejectedWords, maskGood]

/-- Exactly M^256 of the (2M)^256 ideal masked-word tables reject on every
attempt. The numeric failure ratio is therefore exactly 2^-256 under IID
uniform masked draws, and the source returns an exception only on that event. -/
theorem source_256_exhaustion_count (M : Nat) (hM : 0 < M) :
    ((Finset.univ : Finset (Fin 256 → Fin (2 * M))).filter
      (fun draws => firstGood (maskGood M) (List.ofFn draws) = none)).card =
      M^256 := by
  have hEvent :
      (Finset.univ : Finset (Fin 256 → Fin (2 * M))).filter
        (fun draws => firstGood (maskGood M) (List.ofFn draws) = none) =
        rejectedTable M 256 := by
    ext draws
    simpa only [Finset.mem_filter, Finset.mem_univ, true_and] using
      firstGood_none_iff_rejectedTable M 256 draws
  rw [hEvent]
  exact rejectedTable_card M 256 hM

def rawMaskGood (H M : Nat) (raw : Fin (H * (2 * M))) : Bool :=
  decide (raw.val % (2 * M) < M)

def rawRejectedWords (H M : Nat) : Finset (Fin (H * (2 * M))) :=
  Finset.univ.filter (fun raw => ¬ raw.val % (2 * M) < M)

theorem rawRejectedWords_card (H M : Nat) (hM : 0 < M) :
    (rawRejectedWords H M).card = H * M := by
  have hPartition := Finset.card_filter_add_card_filter_not
    (s := (Finset.univ : Finset (Fin (H * (2 * M)))))
    (p := fun raw => raw.val % (2 * M) < M)
  rw [raw_acceptance_count H M hM] at hPartition
  simp only [Finset.card_univ, Fintype.card_fin] at hPartition
  have hFilter :
      (Finset.univ : Finset (Fin (H * (2 * M)))).filter
        (fun raw => ¬ raw.val % (2 * M) < M) = rawRejectedWords H M := by
    ext raw
    simp [rawRejectedWords]
  have hPartition' : H * M + (rawRejectedWords H M).card = H * (2 * M) := by
    rw [← hFilter]
    simpa using hPartition
  have hTotal : H * (2 * M) = 2 * (H * M) := by ring
  have hSimplified := hPartition'.trans hTotal
  omega

def rawRejectedTable (H M attempts : Nat) :
    Finset (Fin attempts → Fin (H * (2 * M))) :=
  Fintype.piFinset (fun _ => rawRejectedWords H M)

theorem rawRejectedTable_card (H M attempts : Nat) (hM : 0 < M) :
    (rawRejectedTable H M attempts).card = (H * M)^attempts := by
  rw [rawRejectedTable, Fintype.card_piFinset_const,
    rawRejectedWords_card H M hM]

theorem raw_firstGood_none_iff_rejectedTable (H M attempts : Nat)
    (draws : Fin attempts → Fin (H * (2 * M))) :
    firstGood (rawMaskGood H M) (List.ofFn draws) = none ↔
      draws ∈ rawRejectedTable H M attempts := by
  rw [firstGood_none_iff_all_rejected]
  simp [rawRejectedTable, rawRejectedWords, rawMaskGood]

/-- Directly for the source-shaped raw-word table, all 256 attempts reject
on exactly `(H*M)^256` of `(H*2*M)^256` possible IID tables. -/
theorem raw_256_exhaustion_count (H M : Nat) (hM : 0 < M) :
    ((Finset.univ : Finset (Fin 256 → Fin (H * (2 * M)))).filter
      (fun draws => firstGood (rawMaskGood H M) (List.ofFn draws) = none)).card =
      (H * M)^256 := by
  have hEvent :
      (Finset.univ : Finset (Fin 256 → Fin (H * (2 * M)))).filter
        (fun draws => firstGood (rawMaskGood H M) (List.ofFn draws) = none) =
        rawRejectedTable H M 256 := by
    ext draws
    simpa only [Finset.mem_filter, Finset.mem_univ, true_and] using
      raw_firstGood_none_iff_rejectedTable H M 256 draws
  rw [hEvent]
  exact rawRejectedTable_card H M 256 hM

/-- Exact rational failure probability 2^-256 for a complete table of
independent uniform raw words, stated by cross multiplication so the theorem
does not depend on a floating-point probability representation. -/
theorem raw_256_exhaustion_fraction (H M : Nat) (hM : 0 < M) :
    2^256 * ((Finset.univ : Finset (Fin 256 → Fin (H * (2 * M)))).filter
      (fun draws => firstGood (rawMaskGood H M) (List.ofFn draws) = none)).card =
      Fintype.card (Fin 256 → Fin (H * (2 * M))) := by
  rw [raw_256_exhaustion_count H M hM, Fintype.card_pi_const,
    Fintype.card_fin]
  have hTotal : H * (2 * M) = 2 * (H * M) := by ring
  rw [hTotal, mul_pow]
  ring

theorem mask_first_hit_equiprobable (M attempts : Nat)
    (first second : Fin (2 * M))
    (hFirst : first.val < M) (hSecond : second.val < M) :
    (outputEvent (maskGood M) attempts first).card =
      (outputEvent (maskGood M) attempts second).card := by
  apply all_good_outputs_equiprobable
  · simpa [maskGood] using hFirst
  · simpa [maskGood] using hSecond

def rawOutputEvent (H M attempts : Nat) (value : Fin (2 * M)) :
    Finset (Fin attempts → Fin (H * (2 * M))) :=
  Finset.univ.filter (fun draws =>
    firstGood (maskGood M)
      (List.ofFn (rawTableEquiv H M attempts draws).2) = some value)

theorem rawOutputEvent_card (H M attempts : Nat)
    (value : Fin (2 * M)) :
    (rawOutputEvent H M attempts value).card =
      H^attempts * (outputEvent (maskGood M) attempts value).card := by
  have hEvent : rawOutputEvent H M attempts value =
      (Finset.univ : Finset (Fin attempts → Fin (H * (2 * M)))).filter
        (fun draws => (rawTableEquiv H M attempts draws).2 ∈
          outputEvent (maskGood M) attempts value) := by
    ext draws
    simp [rawOutputEvent, outputEvent]
  rw [hEvent]
  exact rawTable_event_card H M attempts
    (outputEvent (maskGood M) attempts value)

/-- The source-shaped raw tables are exactly first-hit exchangeable after
129-byte masking, because every complete masked table has H^attempts raw
preimages. This includes the 256-attempt production sampler. -/
theorem raw_first_hit_equiprobable (H M attempts : Nat)
    (first second : Fin (2 * M))
    (hFirst : first.val < M) (hSecond : second.val < M) :
    (rawOutputEvent H M attempts first).card =
      (rawOutputEvent H M attempts second).card := by
  rw [rawOutputEvent_card, rawOutputEvent_card,
    mask_first_hit_equiprobable M attempts first second hFirst hSecond]

/-- The first accepted value lies in any chosen subset of good values with
exactly its cardinality times the common first-hit count. -/
theorem selected_output_card
    {Candidate : Type*} [Fintype Candidate] [DecidableEq Candidate]
    (good : Candidate → Bool) (attempts : Nat)
    (selected : Finset Candidate)
    (anchor : Candidate) (hAnchor : good anchor = true)
    (hSelected : selected ⊆ goodValues good) :
    (selected.biUnion (outputEvent good attempts)).card =
      selected.card * (outputEvent good attempts anchor).card := by
  have hDisjoint :
      ((selected : Finset Candidate) : Set Candidate).PairwiseDisjoint
        (outputEvent good attempts) := by
    intro first _ second _ hDistinct
    exact outputEvent_disjoint good attempts first second hDistinct
  rw [Finset.card_biUnion hDisjoint]
  calc
    ∑ value ∈ selected, (outputEvent good attempts value).card =
        ∑ _value ∈ selected,
          (outputEvent good attempts anchor).card := by
          apply Finset.sum_congr rfl
          intro value hValue
          exact all_good_outputs_equiprobable good attempts value anchor
            (Finset.mem_filter.mp (hSelected hValue)).2 hAnchor
    _ = selected.card * (outputEvent good attempts anchor).card := by simp

theorem acceptedCoreEvent_good (K : Nat) (hK : 0 < K)
    (event : Finset (Fin K)) :
    acceptedCoreEvent K hK event ⊆ goodValues (maskGood (4 * K)) := by
  intro word hWord
  obtain ⟨sourceWord, _, hEq⟩ := Finset.mem_image.mp hWord
  have hSource : sourceWord.val < 4 * K := sourceWord.isLt
  apply Finset.mem_filter.mpr
  constructor
  · exact Finset.mem_univ _
  · subst word
    simp [maskGood, hSource]

/-- For each fixed number of 129-byte draws, the chance of selecting a
candidate core in `event` is proportional to its exact core cardinality.
The common factor counts first-acceptance positions and ignored high bits. -/
theorem raw_selected_core_event_card
    (H K attempts : Nat) (hK : 0 < K)
    (event : Finset (Fin K)) :
    ((Finset.univ : Finset (Fin attempts → Fin (H * (2 * (4 * K))))).filter
      (fun draws => (rawTableEquiv H (4 * K) attempts draws).2 ∈
        (acceptedCoreEvent K hK event).biUnion
          (outputEvent (maskGood (4 * K)) attempts))).card =
      H^attempts * (4 * event.card *
        (outputEvent (maskGood (4 * K)) attempts
          (⟨0, by omega⟩ : Fin (2 * (4 * K)))).card) := by
  rw [rawTable_event_card]
  have hAnchor : maskGood (4 * K)
      (⟨0, by omega⟩ : Fin (2 * (4 * K))) = true := by
    simp [maskGood, hK]
  rw [selected_output_card (maskGood (4 * K)) attempts
    (acceptedCoreEvent K hK event) _ hAnchor
    (acceptedCoreEvent_good K hK event),
    acceptedCoreEvent_card]

end Cryptopals.Rsa39BoundedSampler
