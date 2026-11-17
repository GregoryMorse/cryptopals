import CurvePointAdmission59
import CurveCounterFamily59
import CurveFamilyPlan59

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.CurveFamilyAdmission59
open CurveCounterFamily59 CurveFamilyPlan59 CurveFamilyReadout59

instance elliptic (label : Nat) :
    (AffinePointArithmetic.curve (-95051 : ZMod field) (coefficient label : ZMod field)).IsElliptic := by
  unfold coefficient
  split
  · exact ConcreteCurve.b210_elliptic
  · split
    · exact ConcreteCurve.b504_elliptic
    · exact ConcreteCurve.b727_elliptic

abbrev Point (label : Nat) := CurvePointAdmission59.Point field (-95051) (coefficient label)
abbrev Group (label : Nat) := Multiplicative (Point label)

theorem selected_cardinality (query : Query) (member : query ∈ plan referenceCounts) :
    Nat.card (Point query.1) = referenceOrder query.1 := by
  have certified := PublishedCurveOrdersCertified.all_published_orders
  rw [reference_plan] at member
  simp only [List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl |
    rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
  all_goals
    first
    | exact certified.2.1
    | exact certified.2.2.1
    | exact certified.2.2.2.1

/-- Successful points are never an input. The cursor generates canonical
roots and screens the actual cofactor projections against their prime order. -/
noncomputable def source (counts : List (Nat × Nat)) (query : Query) :
    Option (Group query.1) × Nat := by
  classical
  let selected := CurvePointAdmission59.select field (-95051) (coefficient query.1)
    ((counts.lookup query.1).getD 0) query.2 field 0
  exact (selected.1.map (fun pair => Multiplicative.ofAdd pair.1), selected.2)

theorem source_work (counts : List (Nat × Nat)) (query : Query) :
    (source counts query).2 ≤ field := by
  exact CurvePointAdmission59.select_work field (-95051) (coefficient query.1) _ _ _ _

theorem source_complete (query : Query) (member : query ∈ plan referenceCounts) :
    (source referenceCounts query).1 ≠ none := by
  classical
  have admitted := selected_projection_admissions query member
  have found := CurvePointAdmission59.select_complete field (-95051) (coefficient query.1)
    (referenceOrder query.1) query.2 0 (by decide +kernel)
    (selected_cardinality query member) (selected_order_primes query member) admitted.1 admitted.2
  simpa only [source, referenceOrder, Option.map_eq_none_iff] using found

theorem source_exact (query : Query) (member : query ∈ plan referenceCounts)
    (point : Group query.1) (returned : (source referenceCounts query).1 = some point) :
    orderOf point = query.2 := by
  classical
  obtain ⟨pair, found, equal⟩ := Option.map_eq_some_iff.mp returned
  subst point
  exact CurvePointAdmission59.select_exact_order field (-95051) (coefficient query.1)
    (referenceOrder query.1) query.2 field 0 (selected_order_primes query member) pair.1 pair.2 found

noncomputable def bases (counts : List (Nat × Nat)) (query : Query) : Group query.1 :=
  (source counts query).1.getD 1

theorem bases_exact (query : Query) (member : query ∈ plan referenceCounts) :
    orderOf (bases referenceCounts query) = query.2 := by
  cases returned : (source referenceCounts query).1 with
  | none => exact (source_complete query member returned).elim
  | some point =>
      simpa only [bases, returned, Option.getD_some] using source_exact query member point returned

theorem computed_counts (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables) :
    CurveCounterFamily59.counts accelerated template rounds cap tables = referenceCounts :=
  counts_result accelerated template rounds cap tables

theorem computed_sources_complete (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables) :
    ∀ query ∈ plan (CurveCounterFamily59.counts accelerated template rounds cap tables),
      (source (CurveCounterFamily59.counts accelerated template rounds cap tables) query).1 ≠ none := by
  rw [computed_counts]
  exact source_complete

theorem computed_bases_exact (accelerated : Bool) (template : SEAOriginalGeneratedEntry.Input)
    (rounds cap : Nat) (tables : Nat → SEAEntryPrimalityWork.Tables) :
    ∀ query ∈ plan (CurveCounterFamily59.counts accelerated template rounds cap tables),
      orderOf (bases (CurveCounterFamily59.counts accelerated template rounds cap tables) query) = query.2 := by
  rw [computed_counts]
  exact bases_exact

end Cryptopals.CurveFamilyAdmission59
