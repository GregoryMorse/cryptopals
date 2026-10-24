import LllCompleteQuality62

set_option autoImplicit false

/-! A finite orthogonal certificate can isolate a whole short prefix,
including nuisance directions. This generalizes one-dimensional separation;
it asserts sublattice membership, not an unjustified exact row or sign. -/
namespace Cryptopals.LllPrefixExposure62

open LllReductionState62 LllGramSchmidtUpdates62 LllIntegerCoordinates62
open LllCompleteQuality62 LllQualityNorms62 LllSuccessiveMinima62
open LllCompleteReduction62 IntegerLatticeRowOperations

def PrefixMember {m n : Nat} (basis : Fin m → Fin n → Int) (count : Nat)
    (vector : Fin n → Int) : Prop :=
  ∃ weights : Fin m → Int, (∀ i, count ≤ i.val → weights i = 0) ∧
    integerCombination basis weights = vector

theorem zero_member {m n : Nat} (basis : Fin m → Fin n → Int) (count : Nat) :
    PrefixMember basis count 0 := by
  refine ⟨fun _ => 0, fun _ _ => rfl, ?_⟩
  simp only [integerCombination, zero_smul, Finset.sum_const_zero]

theorem prefix_member_lattice {m n : Nat} (basis : Fin m → Fin n → Int)
    (count : Nat) (vector : Fin n → Int) (member : PrefixMember basis count vector) :
    vector ∈ lattice basis := by
  obtain ⟨weights, _, same⟩ := member
  exact (lattice_coordinates basis vector).mpr ⟨weights, same⟩

theorem outside_prefix_norm_bound {m n : Nat} (reference : State m n)
    (valid : Valid reference) (count : Nat) (threshold : Rat)
    (separated : ∀ i, count ≤ i.val → threshold < reference.norms i)
    (vector : Fin n → Int) (member : vector ∈ lattice reference.basis)
    (outside : ¬PrefixMember reference.basis count vector) :
    threshold < norm (rationalize vector) := by
  have nonzero : vector ≠ 0 := by
    intro same
    exact outside (same ▸ zero_member reference.basis count)
  obtain ⟨weights, same⟩ := (lattice_coordinates reference.basis vector).mp member
  obtain ⟨largest, alive, above⟩ := largest_coordinate weights
    (nonzero_coordinates reference.basis weights (by rwa [same]))
  have after : count ≤ largest.val := by
    by_contra before
    apply outside
    refine ⟨weights, ?_, same⟩
    intro i after
    exact above i (by change largest.val < i.val; omega)
  have bounded := top_norm_bound reference valid weights largest alive above
  rw [same] at bounded
  exact lt_of_lt_of_le (separated largest after) bounded

theorem source_prefix_radius {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun i => rationalize (basis i)))
    (count radius : Nat) (bounded : count ≤ m) (admissible : Admissible basis count radius)
    (row : Fin m) (before : row.val < count) :
    norm (rationalize ((reduceIndependent basis independent).state.basis row)) ≤
      alpha ^ (m - 1) * (radius : Rat) := by
  have nested := minimum_mono basis independent (row.val + 1) count
    (by omega) bounded
  have upper := minimum_le_radius basis independent count radius bounded admissible
  have cast : (minimum basis independent (row.val + 1)
      (Nat.succ_le_of_lt row.isLt) : Rat) ≤ (radius : Rat) := by
    exact_mod_cast le_trans nested upper
  exact le_trans (source_successive_quality basis independent row)
    (mul_le_mul_of_nonneg_left cast (pow_nonneg (by norm_num [alpha]) _))

theorem source_prefix_exposed {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun i => rationalize (basis i)))
    (reference : State m n) (valid : Valid reference)
    (sameLattice : lattice basis = lattice reference.basis)
    (count radius : Nat) (bounded : count ≤ m) (admissible : Admissible basis count radius)
    (separated : ∀ i, count ≤ i.val → alpha ^ (m - 1) * (radius : Rat) < reference.norms i)
    (row : Fin m) (before : row.val < count) :
    PrefixMember reference.basis count ((reduceIndependent basis independent).state.basis row) := by
  by_contra outside
  have member := source_row_member basis independent row
  rw [sameLattice] at member
  have lower := outside_prefix_norm_bound reference valid count _ separated _ member outside
  have upper := source_prefix_radius basis independent count radius bounded admissible row before
  exact (not_lt_of_ge upper) lower

end Cryptopals.LllPrefixExposure62
