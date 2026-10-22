import Mathlib.Data.Finset.Card
import Mathlib.Data.List.OfFn
import Mathlib.Data.Fintype.Pi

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

section UniformTable

variable [Fintype Candidate] [DecidableEq Candidate]

def outputEvent (good : Candidate → Bool) (attempts : Nat)
    (value : Candidate) : Finset (Fin attempts → Candidate) :=
  Finset.univ.filter (fun draws =>
    firstGood good (List.ofFn draws) = some value)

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

end UniformTable

end Cryptopals.Rsa39FirstPrimeLaw
