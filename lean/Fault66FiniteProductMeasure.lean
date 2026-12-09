import Mathlib.Probability.UniformOn
import Mathlib.MeasureTheory.Measure.Real
import Mathlib.Tactic

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 1000000

/-! Generic finite product conditioning. A selected table label has a
disjoint table fiber, while its allowed second-coordinate outcomes may
depend on that label. Count the joint event and turn it into the exact
uniform conditional measure without enumerating the underlying types. -/
namespace Cryptopals.Fault66FiniteProductMeasure

open MeasureTheory ProbabilityTheory
open scoped ENNReal

noncomputable def base {Table World : Type*} [Fintype World]
    (accepted : Finset Table) : Finset (Table × World) := by
  classical
  exact accepted.product Finset.univ

noncomputable def event {Key Table World : Type*}
    (selected : Finset Key) (tableFiber : Key → Finset Table)
    (goodWorlds : Key → Finset World) : Finset (Table × World) := by
  classical
  exact selected.biUnion (fun key =>
    (tableFiber key).product (goodWorlds key))

theorem event_member {Key Table World : Type*}
    (selected : Finset Key) (tableFiber : Key → Finset Table)
    (goodWorlds : Key → Finset World)
    (table : Table) (world : World)
    (member : (table, world) ∈ event selected tableFiber goodWorlds) :
    ∃ key ∈ selected,
      table ∈ tableFiber key ∧ world ∈ goodWorlds key := by
  classical
  change (table, world) ∈ selected.biUnion (fun key =>
    (tableFiber key).product (goodWorlds key)) at member
  obtain ⟨key, inSelected, inProduct⟩ := Finset.mem_biUnion.mp member
  exact ⟨key, inSelected, (Finset.mem_product.mp inProduct).1,
    (Finset.mem_product.mp inProduct).2⟩

theorem event_mem_iff {Key Table World : Type*}
    (selected : Finset Key) (tableFiber : Key → Finset Table)
    (goodWorlds : Key → Finset World)
    (table : Table) (world : World) :
    (table, world) ∈ event selected tableFiber goodWorlds ↔
      ∃ key ∈ selected,
        table ∈ tableFiber key ∧ world ∈ goodWorlds key := by
  classical
  constructor
  · exact event_member selected tableFiber goodWorlds table world
  · rintro ⟨key, selectedKey, tableMember, worldMember⟩
    change (table, world) ∈ selected.biUnion (fun candidate =>
      (tableFiber candidate).product (goodWorlds candidate))
    exact Finset.mem_biUnion.mpr
      ⟨key, selectedKey, Finset.mem_product.mpr
        ⟨tableMember, worldMember⟩⟩

theorem event_subset_base {Key Table World : Type*} [Fintype World]
    (accepted : Finset Table) (selected : Finset Key)
    (tableFiber : Key → Finset Table)
    (goodWorlds : Key → Finset World)
    (included : ∀ key ∈ selected, tableFiber key ⊆ accepted) :
    event selected tableFiber goodWorlds ⊆ base accepted := by
  classical
  intro pair member
  change pair ∈ selected.biUnion (fun key =>
    (tableFiber key).product (goodWorlds key)) at member
  obtain ⟨key, inSelected, inProduct⟩ := Finset.mem_biUnion.mp member
  have inTable := (Finset.mem_product.mp inProduct).1
  change pair ∈ accepted.product (Finset.univ : Finset World)
  exact Finset.mem_product.mpr
    ⟨included key inSelected inTable, Finset.mem_univ _⟩

theorem event_card {Key Table World : Type*}
    (selected : Finset Key) (tableFiber : Key → Finset Table)
    (goodWorlds : Key → Finset World)
    (disjoint : (selected : Set Key).PairwiseDisjoint tableFiber) :
    (event selected tableFiber goodWorlds).card =
      ∑ key ∈ selected,
        (tableFiber key).card * (goodWorlds key).card := by
  classical
  have productsDisjoint : (selected : Set Key).PairwiseDisjoint
      (fun key => (tableFiber key).product (goodWorlds key)) := by
    intro first inFirst second inSecond different
    apply Finset.disjoint_left.mpr
    intro pair firstMember secondMember
    exact Finset.disjoint_left.mp
      (disjoint inFirst inSecond different)
      (Finset.mem_product.mp firstMember).1
      (Finset.mem_product.mp secondMember).1
  change (selected.biUnion (fun key =>
    (tableFiber key).product (goodWorlds key))).card = _
  rw [Finset.card_biUnion productsDisjoint]
  apply Finset.sum_congr rfl
  intro key _
  exact Finset.card_product _ _

theorem base_card {Table World : Type*} [Fintype World]
    (accepted : Finset Table) :
    (base accepted : Finset (Table × World)).card =
      accepted.card * Fintype.card World := by
  classical
  simp [base]

theorem uniform_finset_subset {Ω : Type*}
    [MeasurableSpace Ω] [MeasurableSingletonClass Ω]
    (accepted good : Finset Ω) (included : good ⊆ accepted) :
    (uniformOn (accepted : Set Ω)).real (good : Set Ω) =
      (good.card : ℝ) / accepted.card := by
  classical
  have fraction := uniformOn_apply_finset (s := accepted) (t := good)
  have intersection : accepted ∩ good = good :=
    Finset.inter_eq_right.mpr included
  rw [intersection] at fraction
  rw [measureReal_def, fraction]
  simp only [ENNReal.toReal_div, ENNReal.toReal_natCast]

theorem uniform_univ_conditional_mass {Ω : Type*}
    [Fintype Ω] [MeasurableSpace Ω] [MeasurableSingletonClass Ω]
    (base good : Finset Ω) (included : good ⊆ base)
    (basePositive : 0 < base.card) :
    (uniformOn (↑(Finset.univ : Finset Ω) : Set Ω)).real (↑good : Set Ω) =
      (uniformOn (↑(Finset.univ : Finset Ω) : Set Ω)).real
        (↑base : Set Ω) *
      (uniformOn (↑base : Set Ω)).real (↑good : Set Ω) := by
  classical
  have totalPositive : 0 < (Finset.univ : Finset Ω).card :=
    lt_of_lt_of_le basePositive
      (Finset.card_le_card (Finset.subset_univ base))
  have totalNonzero : ((Finset.univ : Finset Ω).card : ℝ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt totalPositive)
  have baseNonzero : (base.card : ℝ) ≠ 0 := by
    exact_mod_cast (Nat.ne_of_gt basePositive)
  rw [uniform_finset_subset Finset.univ good (Finset.subset_univ good),
    uniform_finset_subset Finset.univ base (Finset.subset_univ base),
    uniform_finset_subset base good included]
  field_simp

theorem weighted_fraction_eq_joint_count {Key : Type*}
    (selected : Finset Key) (tableCount goodCount : Key → Nat)
    (tableTotal worldTotal : Nat) :
    (∑ key ∈ selected,
      (tableCount key : ℚ) * ((goodCount key : ℚ) / worldTotal)) /
        tableTotal =
      ((∑ key ∈ selected,
        tableCount key * goodCount key : Nat) : ℚ) /
        (tableTotal * worldTotal) := by
  simp only [Nat.cast_sum, Nat.cast_mul]
  simp only [div_eq_mul_inv]
  have sumEq :
      (∑ key ∈ selected,
        (tableCount key : ℚ) *
          ((goodCount key : ℚ) * (worldTotal : ℚ)⁻¹)) =
      (∑ key ∈ selected,
        (tableCount key : ℚ) * (goodCount key : ℚ)) *
          (worldTotal : ℚ)⁻¹ := by
    rw [Finset.sum_mul]
    apply Finset.sum_congr rfl
    intro key _
    ring
  rw [sumEq]
  ring

end Cryptopals.Fault66FiniteProductMeasure
