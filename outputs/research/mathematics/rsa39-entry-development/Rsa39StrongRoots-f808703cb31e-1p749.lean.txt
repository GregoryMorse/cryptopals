import Mathlib.GroupTheory.SpecificGroups.Cyclic
import Mathlib.GroupTheory.Index
import Mathlib.Algebra.BigOperators.Group.Finset.Basic
import Mathlib.Data.Fintype.BigOperators
import Mathlib.Tactic

/-!
Finite group root counts used by the strong-liar theorem. The passing set
is a disjoint union: the initial root-of-one fiber and one root-of-minus-one
fiber per square level. Fiber sizes, product counts and transport are proved
without enumerating any group or assuming the desired quarter inequality.
-/

namespace Cryptopals.Rsa39StrongRoots

variable {G H : Type*} [CommGroup G] [Fintype G] [CommGroup H] [Fintype H]

noncomputable def powerRoots (exponent : Nat) (target : G) : Finset G := by
  classical
  exact Finset.univ.filter (fun value => value ^ exponent = target)

theorem powerRoots_mem (exponent : Nat) (target value : G) :
    value ∈ powerRoots exponent target ↔ value ^ exponent = target := by
  classical
  simp only [powerRoots, Finset.mem_filter, Finset.mem_univ, true_and]

theorem powerRoots_one_card [IsCyclic G] (exponent : Nat) :
    (powerRoots exponent (1 : G)).card = (Fintype.card G).gcd exponent := by
  classical
  have h := IsCyclic.card_powMonoidHom_ker G exponent
  rw [Nat.card_eq_fintype_card] at h
  change Fintype.card {value : G // value ^ exponent = 1} = _ at h
  simpa only [Fintype.card_subtype, powerRoots, Nat.card_eq_fintype_card] using h

theorem powerRoots_card_of_root (exponent : Nat) (target : G)
    (hRoot : ∃ value : G, value ^ exponent = target) :
    (powerRoots exponent target).card = (powerRoots exponent (1 : G)).card := by
  classical
  have hTarget : target ∈ Set.range (powMonoidHom exponent : G →* G) := hRoot
  have hOne : (1 : G) ∈ Set.range (powMonoidHom exponent : G →* G) := ⟨1, by simp⟩
  simpa only [powerRoots, powMonoidHom_apply] using
    MonoidHom.card_fiber_eq_of_mem_range (powMonoidHom exponent : G →* G) hTarget hOne

theorem powerRoots_card_le [IsCyclic G] (exponent : Nat) (target : G) :
    (powerRoots exponent target).card ≤ (Fintype.card G).gcd exponent := by
  classical
  by_cases hRoot : ∃ value : G, value ^ exponent = target
  · rw [powerRoots_card_of_root exponent target hRoot, powerRoots_one_card]
  · have hEmpty : powerRoots exponent target = ∅ := by
      apply Finset.eq_empty_iff_forall_notMem.mpr
      intro value hMember
      exact hRoot ⟨value, (powerRoots_mem exponent target value).mp hMember⟩
    simp only [hEmpty, Finset.card_empty, Nat.zero_le]

theorem powerRoots_equiv_card (equiv : G ≃* H) (exponent : Nat) (target : G) :
    (powerRoots exponent target).card = (powerRoots exponent (equiv target)).card := by
  classical
  apply Finset.card_bijective equiv equiv.bijective
  intro value
  simp only [powerRoots_mem, ← map_pow, equiv.injective.eq_iff]

theorem powerRoots_prod_card (exponent : Nat) (first : G) (second : H) :
    (powerRoots exponent (first, second)).card =
      (powerRoots exponent first).card * (powerRoots exponent second).card := by
  classical
  have hSet : powerRoots exponent (first, second) =
      (powerRoots exponent first) ×ˢ (powerRoots exponent second) := by
    ext value
    rcases value with ⟨a, b⟩
    simp only [powerRoots_mem, Finset.mem_product, Prod.pow_mk, Prod.mk.injEq]
  rw [hSet, Finset.card_product]

theorem powerRoots_pi_card {ι : Type*} [Fintype ι] [DecidableEq ι] {groups : ι → Type*}
    [∀ index, CommGroup (groups index)] [∀ index, Fintype (groups index)]
    (exponent : Nat) (target : ∀ index, groups index) :
    (powerRoots exponent target).card = ∏ index, (powerRoots exponent (target index)).card := by
  classical
  have hSet : powerRoots exponent target =
      Fintype.piFinset (fun index => powerRoots exponent (target index)) := by
    ext value
    simp only [powerRoots_mem, Fintype.mem_piFinset, funext_iff, Pi.pow_apply]
  rw [hSet, Fintype.card_piFinset]

omit [Fintype G] in
private theorem involution_power_two (minus : G) (hSquare : minus ^ 2 = 1)
    (count : Nat) (hPositive : 0 < count) : minus ^ (2^count) = 1 := by
  obtain ⟨earlier, rfl⟩ := Nat.exists_eq_succ_of_ne_zero (by omega : count ≠ 0)
  rw [pow_succ', pow_mul, hSquare, one_pow]

omit [Fintype G] in
private theorem later_root_one (exponent earlier later : Nat) (minus value : G)
    (hSquare : minus ^ 2 = 1) (hLess : earlier < later)
    (hEarly : value ^ (exponent * 2^earlier) = minus) :
    value ^ (exponent * 2^later) = 1 := by
  have hSplit : exponent * 2^later = (exponent * 2^earlier) * 2^(later - earlier) := by
    rw [mul_assoc, ← pow_add, Nat.add_sub_of_le (Nat.le_of_lt hLess)]
  rw [hSplit, pow_mul, hEarly]
  exact involution_power_two minus hSquare (later - earlier) (by omega)

theorem initial_stage_disjoint (exponent count : Nat) (minus : G) (hMinus : minus ≠ 1) :
    Disjoint (powerRoots exponent (1 : G)) (powerRoots (exponent * 2^count) minus) := by
  classical
  apply Finset.disjoint_left.mpr
  intro value hInitial hStage
  have hOne := (powerRoots_mem exponent 1 value).mp hInitial
  have hMinusValue := (powerRoots_mem (exponent * 2^count) minus value).mp hStage
  rw [pow_mul, hOne, one_pow] at hMinusValue
  exact hMinus hMinusValue.symm

theorem distinct_stages_disjoint (exponent earlier later : Nat) (minus : G)
    (hSquare : minus ^ 2 = 1) (hMinus : minus ≠ 1) (hDifferent : earlier ≠ later) :
    Disjoint (powerRoots (exponent * 2^earlier) minus)
      (powerRoots (exponent * 2^later) minus) := by
  classical
  apply Finset.disjoint_left.mpr
  intro value hEarlier hLater
  have hEarly := (powerRoots_mem _ minus value).mp hEarlier
  have hLate := (powerRoots_mem _ minus value).mp hLater
  rcases lt_or_gt_of_ne hDifferent with hLess | hLess
  · exact hMinus (hLate.symm.trans (later_root_one exponent earlier later minus value hSquare hLess hEarly))
  · exact hMinus (hEarly.symm.trans (later_root_one exponent later earlier minus value hSquare hLess hLate))

noncomputable def strongRoots (exponent shifts : Nat) (minus : G) : Finset G := by
  classical
  exact powerRoots exponent 1 ∪
    (Finset.range shifts).biUnion (fun count => powerRoots (exponent * 2^count) minus)

theorem strongRoots_mem (exponent shifts : Nat) (minus value : G) :
    value ∈ strongRoots exponent shifts minus ↔
      value ^ exponent = 1 ∨ ∃ count : Nat, count < shifts ∧ value ^ (exponent * 2^count) = minus := by
  classical
  simp only [strongRoots, Finset.mem_union, Finset.mem_biUnion, Finset.mem_range, powerRoots_mem]

theorem strongRoots_card (exponent shifts : Nat) (minus : G)
    (hSquare : minus ^ 2 = 1) (hMinus : minus ≠ 1) :
    (strongRoots exponent shifts minus).card = (powerRoots exponent (1 : G)).card +
      ∑ count ∈ Finset.range shifts, (powerRoots (exponent * 2^count) minus).card := by
  classical
  have hInitial : Disjoint (powerRoots exponent (1 : G))
      ((Finset.range shifts).biUnion (fun count => powerRoots (exponent * 2^count) minus)) := by
    apply (Finset.disjoint_biUnion_right _ _ _).mpr
    intro count _
    exact initial_stage_disjoint exponent count minus hMinus
  have hStages : ((Finset.range shifts) : Set Nat).PairwiseDisjoint
      (fun count => powerRoots (exponent * 2^count) minus) := by
    intro earlier _ later _ hDifferent
    exact distinct_stages_disjoint exponent earlier later minus hSquare hMinus hDifferent
  rw [strongRoots, Finset.card_union_of_disjoint hInitial, Finset.card_biUnion hStages]

end Cryptopals.Rsa39StrongRoots
