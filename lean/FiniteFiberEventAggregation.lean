import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Algebra.BigOperators.Ring.Finset
import Mathlib.Data.Fintype.Card
import Mathlib.Data.Rat.Cast.Order

set_option autoImplicit false
set_option Elab.async false

/-! Equal finite source proportions at every terminal output transfer to
    every predicate of the terminal output, without enumerating the output
    type or evaluating the source cardinal. -/
namespace Cryptopals.FiniteFiberEventAggregation

theorem fiber_sum_bad_event {A B : Type*}
    [Fintype A] [DecidableEq B]
    (result : A → B) (bad : B → Prop) [DecidablePred bad] :
    let outcomes : Finset B := (Finset.univ : Finset A).image result
    (∑ value ∈ outcomes.filter bad,
      Fintype.card {source : A // result source = value}) =
      Fintype.card {source : A // bad (result source)} := by
  classical
  intro outcomes
  simp_rw [Fintype.card_subtype]
  rw [Finset.sum_card_fiberwise_eq_card_filter]
  congr 1
  ext source
  simp [outcomes]

theorem fiber_sum_bad_event_on_superset {A B : Type*}
    [Fintype A] [DecidableEq B]
    (result : A → B) (bad : B → Prop) [DecidablePred bad]
    (outcomes : Finset B)
    (covers : ∀ source : A, result source ∈ outcomes) :
    (∑ value ∈ outcomes.filter bad,
      Fintype.card {source : A // result source = value}) =
      Fintype.card {source : A // bad (result source)} := by
  classical
  simp_rw [Fintype.card_subtype]
  rw [Finset.sum_card_fiberwise_eq_card_filter]
  congr 1
  ext source
  simp [covers source]

theorem cross_count_bad_event {A C B : Type*}
    [Fintype A] [Fintype C] [DecidableEq B]
    (left : A → B) (right : C → B) (bad : B → Prop)
    [DecidablePred bad]
    (fibers : ∀ value : B,
      Fintype.card C *
          Fintype.card {source : A // left source = value} =
        Fintype.card A *
          Fintype.card {source : C // right source = value}) :
    Fintype.card C *
        Fintype.card {source : A // bad (left source)} =
      Fintype.card A *
        Fintype.card {source : C // bad (right source)} := by
  classical
  let outcomes : Finset B :=
    (Finset.univ : Finset A).image left ∪
      (Finset.univ : Finset C).image right
  have leftCovers (source : A) : left source ∈ outcomes := by
    exact Finset.mem_union.mpr
      (Or.inl (Finset.mem_image_of_mem left (Finset.mem_univ source)))
  have rightCovers (source : C) : right source ∈ outcomes := by
    exact Finset.mem_union.mpr
      (Or.inr (Finset.mem_image_of_mem right (Finset.mem_univ source)))
  have leftSum := fiber_sum_bad_event_on_superset left bad outcomes leftCovers
  have rightSum := fiber_sum_bad_event_on_superset right bad outcomes rightCovers
  calc
    Fintype.card C * Fintype.card {source : A // bad (left source)} =
        Fintype.card C *
          (∑ value ∈ outcomes.filter bad,
            Fintype.card {source : A // left source = value}) := by
              rw [leftSum]
    _ = ∑ value ∈ outcomes.filter bad,
          Fintype.card C *
            Fintype.card {source : A // left source = value} := by
              rw [Finset.mul_sum]
    _ = ∑ value ∈ outcomes.filter bad,
          Fintype.card A *
            Fintype.card {source : C // right source = value} := by
              apply Finset.sum_congr rfl
              intro value _
              exact fibers value
    _ = Fintype.card A *
          (∑ value ∈ outcomes.filter bad,
            Fintype.card {source : C // right source = value}) := by
              rw [Finset.mul_sum]
    _ = Fintype.card A *
          Fintype.card {source : C // bad (right source)} := by
              rw [rightSum]

theorem bad_event_fraction_eq {A C B : Type*}
    [Fintype A] [Fintype C] [Nonempty A] [Nonempty C]
    [DecidableEq B]
    (left : A → B) (right : C → B) (bad : B → Prop)
    [DecidablePred bad]
    (fibers : ∀ value : B,
      Fintype.card C *
          Fintype.card {source : A // left source = value} =
        Fintype.card A *
          Fintype.card {source : C // right source = value}) :
    (Fintype.card {source : A // bad (left source)} : ℚ) /
        Fintype.card A =
      (Fintype.card {source : C // bad (right source)} : ℚ) /
        Fintype.card C := by
  have leftNonzero : (Fintype.card A : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt (Fintype.card_pos : 0 < Fintype.card A))
  have rightNonzero : (Fintype.card C : ℚ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt (Fintype.card_pos : 0 < Fintype.card C))
  apply (div_eq_div_iff leftNonzero rightNonzero).mpr
  have count := cross_count_bad_event left right bad fibers
  exact_mod_cast (by simpa only [mul_comm] using count)

end Cryptopals.FiniteFiberEventAggregation
