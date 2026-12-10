import Mathlib.Data.Finset.Card
import Mathlib.Data.List.OfFn
import Mathlib.Data.Fintype.Pi
import Mathlib.Algebra.BigOperators.Group.Finset.Basic

/-!
The finite exchangeability lemma behind Challenge 39's first-accepted-prime
sampler. It concerns the ideal independent uniform candidate table; OS
randomness and bounded-sampler rejection remain separate events.
-/

namespace Cryptopals.Rsa39FirstPrimeLaw

variable {Candidate : Type*}

def firstGood (good : Candidate → Bool) : List Candidate → Option Candidate
  | [] => none
  | candidate :: rest =>
      if good candidate then some candidate else firstGood good rest

theorem firstGood_map (good : Candidate → Bool) (σ : Candidate ≃ Candidate)
    (hGood : ∀ candidate, good (σ candidate) = good candidate)
    (draws : List Candidate) :
    firstGood good (draws.map σ) = (firstGood good draws).map σ := by
  induction draws with
  | nil => rfl
  | cons candidate rest ih =>
      simp only [List.map_cons, firstGood, hGood]
      split_ifs <;> simp [ih]

theorem firstGood_output_good (good : Candidate → Bool)
    (draws : List Candidate) (value : Candidate)
    (h : firstGood good draws = some value) : good value = true := by
  induction draws with
  | nil => simp [firstGood] at h
  | cons candidate rest ih =>
      by_cases hCandidate : good candidate = true
      · simp [firstGood, hCandidate] at h
        subst value
        exact hCandidate
      · simp [firstGood, hCandidate] at h
        exact ih h

section UniformTable

variable [Fintype Candidate] [DecidableEq Candidate]

def outputEvent (good : Candidate → Bool) (attempts : Nat)
    (value : Candidate) : Finset (Fin attempts → Candidate) :=
  Finset.univ.filter (fun draws =>
    firstGood good (List.ofFn draws) = some value)

theorem outputEvent_selects (good : Candidate → Bool) (attempts : Nat)
    (value : Candidate) (table : Fin attempts → Candidate)
    (member : table ∈ outputEvent good attempts value) :
    firstGood good (List.ofFn table) = some value :=
  (Finset.mem_filter.mp member).2

def goodValues (good : Candidate → Bool) : Finset Candidate :=
  Finset.univ.filter (fun value => good value = true)

def successEvent (good : Candidate → Bool) (attempts : Nat) :
    Finset (Fin attempts → Candidate) :=
  Finset.univ.filter (fun draws =>
    firstGood good (List.ofFn draws) ≠ none)

theorem outputEvent_disjoint (good : Candidate → Bool) (attempts : Nat)
    (first second : Candidate) (hDistinct : first ≠ second) :
    Disjoint (outputEvent good attempts first)
      (outputEvent good attempts second) := by
  apply Finset.disjoint_left.mpr
  intro draws hFirst hSecond
  have hA := (Finset.mem_filter.mp hFirst).2
  have hB := (Finset.mem_filter.mp hSecond).2
  rw [hA] at hB
  exact hDistinct (Option.some.inj hB)

theorem successEvent_partition (good : Candidate → Bool) (attempts : Nat) :
    successEvent good attempts =
      (goodValues good).biUnion (outputEvent good attempts) := by
  ext draws
  simp only [successEvent, goodValues, outputEvent,
    Finset.mem_filter, Finset.mem_univ, true_and, Finset.mem_biUnion]
  constructor
  · intro hSuccess
    cases hResult : firstGood good (List.ofFn draws) with
    | none => exact False.elim (hSuccess hResult)
    | some value =>
        exact ⟨value, firstGood_output_good good _ value hResult,
          by simp⟩
  · rintro ⟨value, _, hResult⟩ hNone
    rw [hResult] at hNone
    cases hNone

def mapTable (σ : Candidate ≃ Candidate) (attempts : Nat) :
    (Fin attempts → Candidate) ≃ (Fin attempts → Candidate) where
  toFun draws index := σ (draws index)
  invFun draws index := σ.symm (draws index)
  left_inv draws := by funext index; simp
  right_inv draws := by funext index; simp

/-- Every good candidate has the same finite number of IID-uniform tables
for which it is the first accepted candidate. This is the essential
first-hit uniformity argument; the table-size denominator is common. -/
theorem outputEvent_card_equivariant
    (good : Candidate → Bool) (attempts : Nat)
    (σ : Candidate ≃ Candidate)
    (hGood : ∀ candidate, good (σ candidate) = good candidate)
    (value : Candidate) :
    (outputEvent good attempts value).card =
      (outputEvent good attempts (σ value)).card := by
  classical
  apply Finset.card_bijective (mapTable σ attempts)
    (mapTable σ attempts).bijective
  intro draws
  simp only [outputEvent, Finset.mem_filter, Finset.mem_univ, true_and]
  have hMap : List.ofFn (mapTable σ attempts draws) =
      (List.ofFn draws).map σ := by
    simp [mapTable, List.ofFn_comp']
  rw [hMap, firstGood_map good σ hGood]
  cases hFirst : firstGood good (List.ofFn draws) with
  | none => simp
  | some candidate =>
      simp [σ.injective.eq_iff]

theorem all_good_outputs_equiprobable
    (good : Candidate → Bool) (attempts : Nat)
    (first second : Candidate)
    (hFirst : good first = true) (hSecond : good second = true) :
    (outputEvent good attempts first).card =
      (outputEvent good attempts second).card := by
  let σ := Equiv.swap first second
  have hPreserve (candidate : Candidate) :
      good (σ candidate) = good candidate := by
    by_cases hLeft : candidate = first
    · subst candidate
      simp [σ, Equiv.swap_apply_left, hFirst, hSecond]
    by_cases hRight : candidate = second
    · subst candidate
      simp [σ, Equiv.swap_apply_right, hFirst, hSecond]
    · simp [σ, Equiv.swap_apply_of_ne_of_ne hLeft hRight]
  simpa only [σ, Equiv.swap_apply_left] using
    outputEvent_card_equivariant good attempts σ hPreserve first

theorem successEvent_card
    (good : Candidate → Bool) (attempts : Nat)
    (anchor : Candidate) (hAnchor : good anchor = true) :
    (successEvent good attempts).card =
      (goodValues good).card *
        (outputEvent good attempts anchor).card := by
  rw [successEvent_partition]
  have hDisjoint :
      ((goodValues good : Finset Candidate) : Set Candidate).PairwiseDisjoint
        (outputEvent good attempts) := by
    intro first _ second _ hDistinct
    exact outputEvent_disjoint good attempts first second hDistinct
  rw [Finset.card_biUnion hDisjoint]
  calc
    ∑ value ∈ goodValues good, (outputEvent good attempts value).card =
        ∑ _value ∈ goodValues good,
          (outputEvent good attempts anchor).card := by
          apply Finset.sum_congr rfl
          intro value hValue
          exact all_good_outputs_equiprobable good attempts value anchor
            (Finset.mem_filter.mp hValue).2 hAnchor
    _ = (goodValues good).card *
          (outputEvent good attempts anchor).card := by simp

def pairOutputEvent (good : Candidate → Bool) (attempts : Nat)
    (pair : Candidate × Candidate) :
    Finset ((Fin attempts → Candidate) × (Fin attempts → Candidate)) :=
  (outputEvent good attempts pair.1).product
    (outputEvent good attempts pair.2)

def pairSuccessEvent (good : Candidate → Bool) (attempts : Nat) :
    Finset ((Fin attempts → Candidate) × (Fin attempts → Candidate)) :=
  (successEvent good attempts).product (successEvent good attempts)

def pairAcceptedEvent (good : Candidate → Bool) (attempts : Nat)
    (accepted : Finset (Candidate × Candidate)) :
    Finset ((Fin attempts → Candidate) × (Fin attempts → Candidate)) :=
  accepted.biUnion (pairOutputEvent good attempts)

theorem pairOutputEvent_disjoint
    (good : Candidate → Bool) (attempts : Nat)
    (first second : Candidate × Candidate) (hDistinct : first ≠ second) :
    Disjoint (pairOutputEvent good attempts first)
      (pairOutputEvent good attempts second) := by
  apply Finset.disjoint_left.mpr
  intro tables hFirst hSecond
  have hA := Finset.mem_product.mp hFirst
  have hB := Finset.mem_product.mp hSecond
  have hFirstValue := (Finset.mem_filter.mp hA.1).2
  have hSecondValue := (Finset.mem_filter.mp hB.1).2
  have hFirstEq : first.1 = second.1 := by
    rw [hFirstValue] at hSecondValue
    exact Option.some.inj hSecondValue
  have hFirstValueTwo := (Finset.mem_filter.mp hA.2).2
  have hSecondValueTwo := (Finset.mem_filter.mp hB.2).2
  have hSecondEq : first.2 = second.2 := by
    rw [hFirstValueTwo] at hSecondValueTwo
    exact Option.some.inj hSecondValueTwo
  exact hDistinct (Prod.ext hFirstEq hSecondEq)

theorem pairAcceptedEvent_card
    (good : Candidate → Bool) (attempts : Nat)
    (accepted : Finset (Candidate × Candidate))
    (anchor : Candidate) (hAnchor : good anchor = true)
    (hAccepted : accepted ⊆ (goodValues good).product (goodValues good)) :
    (pairAcceptedEvent good attempts accepted).card =
      accepted.card * (outputEvent good attempts anchor).card^2 := by
  unfold pairAcceptedEvent
  have hDisjoint :
      ((accepted : Finset (Candidate × Candidate)) : Set (Candidate × Candidate)).PairwiseDisjoint
        (pairOutputEvent good attempts) := by
    intro first _ second _ hDistinct
    exact pairOutputEvent_disjoint good attempts first second hDistinct
  rw [Finset.card_biUnion hDisjoint]
  calc
    ∑ pair ∈ accepted, (pairOutputEvent good attempts pair).card =
        ∑ _pair ∈ accepted,
          (outputEvent good attempts anchor).card^2 := by
          apply Finset.sum_congr rfl
          intro pair hPair
          have hGood := Finset.mem_product.mp (hAccepted hPair)
          have hFirst := all_good_outputs_equiprobable good attempts
            pair.1 anchor (Finset.mem_filter.mp hGood.1).2 hAnchor
          have hSecond := all_good_outputs_equiprobable good attempts
            pair.2 anchor (Finset.mem_filter.mp hGood.2).2 hAnchor
          simp only [pairOutputEvent, Finset.product_eq_sprod,
            Finset.card_product, hFirst, hSecond, pow_two]
    _ = accepted.card * (outputEvent good attempts anchor).card^2 := by simp

theorem pairSuccessEvent_card
    (good : Candidate → Bool) (attempts : Nat)
    (anchor : Candidate) (hAnchor : good anchor = true) :
    (pairSuccessEvent good attempts).card =
      ((goodValues good).card *
        (outputEvent good attempts anchor).card)^2 := by
  simp only [pairSuccessEvent, Finset.product_eq_sprod,
    Finset.card_product, successEvent_card good attempts anchor hAnchor,
    pow_two]

/-- Exact conditional law, written without division: conditioned on both
bounded searches succeeding, the first accepted pair is uniform over the
ordered square of good candidates. -/
theorem pair_conditional_uniform
    (good : Candidate → Bool) (attempts : Nat)
    (accepted : Finset (Candidate × Candidate))
    (anchor : Candidate) (hAnchor : good anchor = true)
    (hAccepted : accepted ⊆ (goodValues good).product (goodValues good)) :
    (pairAcceptedEvent good attempts accepted).card *
        (goodValues good).card^2 =
      accepted.card * (pairSuccessEvent good attempts).card := by
  rw [pairAcceptedEvent_card good attempts accepted anchor hAnchor hAccepted,
    pairSuccessEvent_card good attempts anchor hAnchor]
  simp only [pow_two]
  ac_rfl

theorem pair_acceptance_at_least_three_eighths
    (good : Candidate → Bool) (attempts : Nat)
    (accepted : Finset (Candidate × Candidate))
    (anchor : Candidate) (hAnchor : good anchor = true)
    (hAccepted : accepted ⊆ (goodValues good).product (goodValues good))
    (hPopulation : 3 * (goodValues good).card^2 ≤ 8 * accepted.card) :
    3 * (pairSuccessEvent good attempts).card ≤
      8 * (pairAcceptedEvent good attempts accepted).card := by
  rw [pairAcceptedEvent_card good attempts accepted anchor hAnchor hAccepted,
    pairSuccessEvent_card good attempts anchor hAnchor]
  have h := Nat.mul_le_mul_right
    ((outputEvent good attempts anchor).card^2) hPopulation
  calc
    3 * ((goodValues good).card *
        (outputEvent good attempts anchor).card)^2 =
        (3 * (goodValues good).card^2) *
          (outputEvent good attempts anchor).card^2 := by
          simp only [pow_two]
          ac_rfl
    _ ≤ (8 * accepted.card) *
          (outputEvent good attempts anchor).card^2 := h
    _ = 8 * (accepted.card *
          (outputEvent good attempts anchor).card^2) := by ac_rfl

end UniformTable

end Cryptopals.Rsa39FirstPrimeLaw
