import CanonicalPointSigns
import FiniteResidueGroupCompletion
import SignedCrtRepresentatives

set_option autoImplicit false

/-! Complete composition from manual canonical point signs and signed CRT
representatives to the computed finite group search. Every return is a
canonical scalar with the same public point coordinate. An exact base order
identifies the entire possible output class, including the zero branch. -/
namespace Cryptopals.CanonicalResidueCompletion

open Cryptopals.AffinePointArithmetic
open Cryptopals.AffineCanonicalCoordinates
open Cryptopals.CanonicalPointSigns
open Cryptopals.FiniteResidueGroupCompletion

variable (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
variable [(curve (a : ZMod p) (b : ZMod p)).IsElliptic]

noncomputable def parameters (base : Point p a b) (limit modulus : Nat) (input : Int) :
    Parameters (Point p a b) (Option Nat) :=
  ⟨base, limit, modulus, coordinate p a b, some (normalize p input)⟩

noncomputable def complete (base : Point p a b) (limit modulus : Nat) (input : Int)
    (residues : List Nat) (proposals : Point p a b → Nat → Option Nat) : Option Nat × Nat := by
  classical
  exact search (parameters p a b base limit modulus input) (points p a b input) residues proposals

theorem complete_sound (base : Point p a b) (limit modulus : Nat) (input : Int)
    (residues : List Nat) (proposals : Point p a b → Nat → Option Nat) (candidate : Nat)
    (positive : 0 < modulus) (canonical : ∀ residue ∈ residues, residue < modulus)
    (safeStride : 2 * modulus ≤ limit)
    (found : (complete p a b base limit modulus input residues proposals).1 = some candidate) :
    candidate < limit ∧ coordinate p a b (candidate • base) = some (normalize p input) := by
  classical
  exact search_sound (parameters p a b base limit modulus input) _ residues proposals candidate
    positive canonical safeStride found

theorem complete_total (large : 2 < p) (base : Point p a b) (limit modulus : Nat) (input : Int)
    (residues : List Nat) (proposals : Point p a b → Nat → Option Nat) (value : Nat)
    (positive : 0 < modulus) (within : value < limit)
    (represented : value % modulus ∈ residues)
    (observed : coordinate p a b (value • base) = some (normalize p input)) :
    ∃ candidate, (complete p a b base limit modulus input residues proposals).1 = some candidate := by
  classical
  exact search_complete (parameters p a b base limit modulus input) _ residues proposals value
    positive within ((points_exact p a b large input (value • base)).2 observed) represented observed

theorem complete_correct (large : 2 < p) (base : Point p a b) (limit modulus : Nat) (input : Int)
    (residues : List Nat) (proposals : Point p a b → Nat → Option Nat) (value : Nat)
    (positive : 0 < modulus) (within : value < limit)
    (canonical : ∀ residue ∈ residues, residue < modulus) (safeStride : 2 * modulus ≤ limit)
    (represented : value % modulus ∈ residues)
    (observed : coordinate p a b (value • base) = some (normalize p input)) :
    ∃ candidate, (complete p a b base limit modulus input residues proposals).1 = some candidate ∧
      candidate < limit ∧ (candidate • base = value • base ∨ candidate • base = -(value • base)) := by
  classical
  obtain ⟨candidate, found⟩ := complete_total p a b large base limit modulus input residues proposals value
    positive within represented observed
  obtain ⟨bounded, same⟩ := complete_sound p a b base limit modulus input residues proposals candidate
    positive canonical safeStride found
  exact ⟨candidate, found, bounded,
    (coordinate_eq_iff_sign p a b _ _).1 (same.trans observed.symm)⟩

omit [(curve (a : ZMod p) (b : ZMod p)).IsElliptic] in
theorem scalar_sign_class (base : Point p a b) (limit value candidate : Nat)
    (exactOrder : addOrderOf base = limit) (within : value < limit) (candidateWithin : candidate < limit)
    (same : candidate • base = value • base ∨ candidate • base = -(value • base)) :
    candidate = value ∨ value ≠ 0 ∧ candidate = limit - value := by
  have injective : Set.InjOn (fun scalar : Nat => scalar • base) (Set.Iio limit) := by
    simpa only [exactOrder] using nsmul_injOn_Iio_addOrderOf (x := base)
  rcases same with equal | opposite
  · exact Or.inl (injective candidateWithin within equal)
  · by_cases zero : value = 0
    · apply Or.inl
      apply injective candidateWithin within
      simpa only [zero, zero_nsmul, neg_zero] using opposite
    · have split : value + (limit - value) = limit := by omega
      have period : limit • base = 0 := by rw [← exactOrder]; exact addOrderOf_nsmul_eq_zero base
      have sumZero : value • base + (limit - value) • base = 0 := by rw [← add_nsmul, split]; exact period
      have complement : (limit - value) • base = -(value • base) := by
        apply eq_neg_of_add_eq_zero_left
        simpa only [add_comm] using sumZero
      have complementWithin : limit - value < limit := by omega
      exact Or.inr ⟨zero, injective candidateWithin complementWithin (opposite.trans complement.symm)⟩

theorem complete_scalar_class (large : 2 < p) (base : Point p a b) (limit modulus : Nat) (input : Int)
    (residues : List Nat) (proposals : Point p a b → Nat → Option Nat) (value : Nat)
    (exactOrder : addOrderOf base = limit) (positive : 0 < modulus) (within : value < limit)
    (canonical : ∀ residue ∈ residues, residue < modulus) (safeStride : 2 * modulus ≤ limit)
    (represented : value % modulus ∈ residues)
    (observed : coordinate p a b (value • base) = some (normalize p input)) :
    ∃ candidate, (complete p a b base limit modulus input residues proposals).1 = some candidate ∧
      candidate < limit ∧ (candidate = value ∨ value ≠ 0 ∧ candidate = limit - value) := by
  obtain ⟨candidate, found, bounded, same⟩ := complete_correct p a b large base limit modulus input residues proposals value
    positive within canonical safeStride represented observed
  exact ⟨candidate, found, bounded, scalar_sign_class p a b base limit value candidate exactOrder within bounded same⟩

theorem complete_count (base : Point p a b) (limit modulus : Nat) (input : Int)
    (residues : List Nat) (proposals : Point p a b → Nat → Option Nat) :
    (complete p a b base limit modulus input residues proposals).2 ≤ 2 * residues.length := by
  classical
  exact (search_count_le (parameters p a b base limit modulus input) _ residues proposals).trans
    (Nat.mul_le_mul_right residues.length (points_length_le p a b input))

theorem signed_crt_completion (large : 2 < p) (base : Point p a b) (limit : Nat) (input : Int)
    (inputs : List SubgroupCrt57.Congruence) (proposals : Point p a b → Nat → Option Nat) (value : Nat)
    (exactOrder : addOrderOf base = limit) (nonempty : inputs ≠ [])
    (positive : GeneralizedCrtCorrectness.PositiveModuli inputs) (within : value < limit)
    (safeStride : 2 * SubgroupCrt57.periodFrom inputs 1 ≤ limit)
    (satisfies : SignedCongruenceEnumeration.SignedSatisfies (value : Int) inputs)
    (observed : coordinate p a b (value • base) = some (normalize p input)) :
    ∃ candidate,
      (complete p a b base limit (SubgroupCrt57.periodFrom inputs 1) input
        (SignedCrtRepresentatives.representatives inputs) proposals).1 = some candidate ∧
      candidate < limit ∧ (candidate = value ∨ value ≠ 0 ∧ candidate = limit - value) := by
  apply complete_scalar_class p a b large base limit _ input _ proposals value exactOrder
    (SubgroupCrt57.period_positive inputs 1 (by decide) positive) within
    (fun residue member => SignedCrtRepresentatives.representatives_bounded inputs residue positive member) safeStride
  · exact (SignedCrtRepresentatives.representatives_exact inputs value nonempty positive).2 satisfies
  · exact observed

theorem signed_crt_count (base : Point p a b) (limit : Nat) (input : Int)
    (inputs : List SubgroupCrt57.Congruence) (proposals : Point p a b → Nat → Option Nat) :
    (complete p a b base limit (SubgroupCrt57.periodFrom inputs 1) input
      (SignedCrtRepresentatives.representatives inputs) proposals).2 ≤ 2 * 2 ^ inputs.length :=
  (complete_count p a b base limit _ input _ proposals).trans
    (Nat.mul_le_mul_left 2 (SignedCrtRepresentatives.representatives_count_le inputs))

end Cryptopals.CanonicalResidueCompletion
