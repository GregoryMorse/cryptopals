import TwistReadoutScan60
import Mathlib.Tactic.Linarith

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistCorrelation60

/-- Manual duplicate removal. Zero and coincident sign branches stay valid;
the program never truncates the candidate list to two assumed-good values. -/
def distinct : List Nat → List Nat
  | [] => []
  | value :: rest => if value ∈ rest then distinct rest else value :: distinct rest

def distinctWork : List Nat → Nat
  | [] => 0
  | _ :: rest => rest.length + 1 + distinctWork rest

theorem distinct_mem (value : Nat) (values : List Nat) :
    value ∈ distinct values ↔ value ∈ values := by
  induction values with
  | nil => simp [distinct]
  | cons first rest ih =>
      by_cases present : first ∈ rest
      · simp only [distinct, present, ↓reduceIte, ih, List.mem_cons]
        constructor
        · exact Or.inr
        · rintro (rfl | member) <;> assumption
      · simp only [distinct, present, ↓reduceIte, List.mem_cons, ih]

theorem distinct_nodup (values : List Nat) : (distinct values).Nodup := by
  induction values with
  | nil => exact List.nodup_nil
  | cons first rest ih =>
      by_cases present : first ∈ rest
      · simpa only [distinct, present, ↓reduceIte] using ih
      · simpa only [distinct, present, ↓reduceIte, List.nodup_cons, distinct_mem] using And.intro present ih

theorem distinct_length (values : List Nat) : (distinct values).length ≤ values.length := by
  induction values with
  | nil => exact le_refl _
  | cons first rest ih =>
      simp only [distinct]
      split <;> simp only [List.length_cons] <;> omega

theorem distinct_work (values : List Nat) : distinctWork values ≤ values.length^2 := by
  induction values with
  | nil => decide
  | cons first rest ih =>
      simp only [distinctWork, List.length_cons]
      nlinarith

variable {G Tag : Type} [AddCommGroup G] [DecidableEq Tag]

def filter (base : G) (tag : G → Tag) (observed : Tag) (values : List Nat) : List Nat :=
  distinct (values.filter (fun value => decide (tag (value • base) = observed)))

theorem filter_mem (base : G) (tag : G → Tag) (observed : Tag) (values : List Nat) (value : Nat) :
    value ∈ filter base tag observed values ↔ value ∈ values ∧ tag (value • base) = observed := by
  simp only [filter, distinct_mem, List.mem_filter, decide_eq_true_eq]

theorem filter_length (base : G) (tag : G → Tag) (observed : Tag) (values : List Nat) :
    (filter base tag observed values).length ≤ values.length :=
  (distinct_length _).trans (List.length_filter_le _ _)

/-- The true branch is retained even when unrelated tags collide. Only the
probabilistic narrowing claim needs separation; completeness does not. -/
theorem true_retained (base : G) (order secret : Nat) (tag : G → Tag) (observed : Tag)
    (values : List Nat) (exactOrder : addOrderOf base = order)
    (honest : observed = tag (secret • base)) (represented : secret % order ∈ values) :
    secret % order ∈ filter base tag observed values := by
  apply (filter_mem base tag observed values _).mpr
  refine ⟨represented, ?_⟩
  have reduction : (secret % order) • base = secret • base := by
    simpa only [exactOrder] using mod_addOrderOf_nsmul base secret
  rw [reduction, honest]

theorem at_most_two (base : G) (order secret : Nat) (tag : G → Tag) (observed : Tag)
    (values : List Nat) (positive : 0 < order) (exactOrder : addOrderOf base = order)
    (honest : observed = tag (secret • base)) (canonical : ∀ value ∈ values, value < order)
    (separates : ∀ left right, left < order → right < order →
      tag (left • base) = tag (right • base) → left • base = right • base ∨ left • base = -(right • base)) :
    (filter base tag observed values).length ≤ 2 := by
  have contained : (filter base tag observed values).toFinset ⊆ {secret % order, order - secret % order} := by
    intro value member
    have hit := (filter_mem base tag observed values value).mp (List.mem_toFinset.mp member)
    have signs := TwistUnsignedOracle.tag_match_has_signed_residue base order secret value tag
      positive exactOrder (canonical value hit.1) separates (hit.2.trans honest)
    simpa only [Finset.mem_insert, Finset.mem_singleton] using signs
  have nodup : (filter base tag observed values).Nodup := distinct_nodup _
  rw [← List.toFinset_card_of_nodup nodup]
  exact (Finset.card_le_card contained).trans Finset.card_le_two

end Cryptopals.TwistCorrelation60
