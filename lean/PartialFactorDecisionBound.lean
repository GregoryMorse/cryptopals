import PartialFactorPrimality
import Mathlib.Data.Finset.Card

set_option autoImplicit false

/-! A checked partial-factor certificate can turn a sampled prime decision into
an exact positive decision. For any finite sample space, every error of the
augmented decision was already an error of the sampled decision. -/
namespace Cryptopals.PartialFactorDecisionBound

open PartialFactorPrimality (FactorRow)

def augment (n : Nat) (candidate : Option (List FactorRow)) (fallback : Option Bool) : Option Bool :=
  match candidate with
  | none => fallback
  | some rows =>
    if PartialFactorPrimality.check n rows = true then some true else fallback

theorem augment_certified (n : Nat) (rows : List FactorRow) (fallback : Option Bool)
    (accepted : PartialFactorPrimality.check n rows = true) :
    augment n (some rows) fallback = some (decide n.Prime) := by
  have prime := PartialFactorPrimality.check_sound rows accepted
  simp [augment, accepted, prime]

theorem augment_correct_or_fallback (n : Nat) (candidate : Option (List FactorRow))
    (fallback : Option Bool) :
    augment n candidate fallback = some (decide n.Prime) ∨
      augment n candidate fallback = fallback := by
  cases candidate with
  | none => exact Or.inr rfl
  | some rows =>
    by_cases accepted : PartialFactorPrimality.check n rows = true
    · exact Or.inl (augment_certified n rows fallback accepted)
    · exact Or.inr (by simp [augment, accepted])

theorem augment_failure_implies_fallback_failure (n : Nat)
    (candidate : Option (List FactorRow)) (fallback : Option Bool)
    (failure : augment n candidate fallback ≠ some (decide n.Prime)) :
    fallback ≠ some (decide n.Prime) := by
  rcases augment_correct_or_fallback n candidate fallback with correct | same
  · exact False.elim (failure correct)
  · rw [same] at failure
    exact failure

noncomputable def failures {Ω : Type*} [Fintype Ω] [DecidableEq Ω] (n : Nat)
    (candidate : Option (List FactorRow)) (fallback : Ω → Option Bool) : Finset Ω :=
  Finset.univ.filter (fun sample => augment n candidate (fallback sample) ≠ some (decide n.Prime))

theorem failures_subset {Ω : Type*} [Fintype Ω] [DecidableEq Ω] (n : Nat)
    (candidate : Option (List FactorRow)) (fallback : Ω → Option Bool) :
    failures n candidate fallback ⊆
      Finset.univ.filter (fun sample => fallback sample ≠ some (decide n.Prime)) := by
  intro sample failing
  simp only [failures, Finset.mem_filter, Finset.mem_univ, true_and] at failing ⊢
  exact augment_failure_implies_fallback_failure n candidate (fallback sample) failing

theorem bound_128 {Ω : Type*} [Fintype Ω] [DecidableEq Ω] (n : Nat)
    (candidate : Option (List FactorRow)) (fallback : Ω → Option Bool)
    (fallbackBound :
      (Finset.univ.filter (fun sample => fallback sample ≠ some (decide n.Prime))).card *
        2 ^ 128 ≤ Fintype.card Ω) :
    (failures n candidate fallback).card * 2 ^ 128 ≤ Fintype.card Ω := by
  have cardinality := Finset.card_le_card (failures_subset n candidate fallback)
  exact (Nat.mul_le_mul_right (2 ^ 128) cardinality).trans fallbackBound

theorem zero_failures_of_certificate {Ω : Type*} [Fintype Ω] [DecidableEq Ω] (n : Nat)
    (rows : List FactorRow) (fallback : Ω → Option Bool)
    (accepted : PartialFactorPrimality.check n rows = true) :
    failures n (some rows) fallback = ∅ := by
  ext sample
  simp [failures, augment_certified n rows (fallback sample) accepted]

end Cryptopals.PartialFactorDecisionBound
