import LllCompleteQuality62
import LllPlanarReadout62

set_option autoImplicit false

/-! Exact oriented modular readout of the actual total reducer under a
meaningful geometric separation condition. A finite orthogonal reference
certificate supplies that condition. These are explicit sufficient-domain
theorems, not a claim that arbitrary input data meets the certificate. -/
namespace Cryptopals.LllCompleteReadout62

open LllReductionState62 LllGramSchmidtUpdates62 LllCompleteReduction62
open LllCompleteQuality62 LllPrimitiveExposure62 LllQualityNorms62
open LllPlanarReadout62 IntegerLatticeRowOperations

theorem signed_readout {n : Nat} (row target : Fin n → Int)
    (x y : Fin n) (q d axis : Int) (positive : 0 < q)
    (horizontalCoordinate : target x = axis * q - d) (verticalCoordinate : target y = q)
    (signed : row = target ∨ row = -target) : readout q (row x) (row y) = d % q := by
  rcases signed with same | same
  · rw [same, horizontalCoordinate, verticalCoordinate]
    simpa only [horizontal, vertical, one_mul] using positive_readout q d axis positive
  · rw [same, Pi.neg_apply, Pi.neg_apply, horizontalCoordinate, verticalCoordinate]
    have horizontalEq : -(axis * q - d) = horizontal q d (-axis) (-1) := by
      dsimp [horizontal]
      ring
    rw [horizontalEq]
    simpa only [vertical, neg_one_mul] using negative_readout q d (-axis) positive

theorem source_direction_readout {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun i => rationalize (basis i)))
    (first : Fin m) (zero : first.val = 0) (target : Fin n → Int)
    (member : target ∈ lattice basis) (gap : DirectionGap basis target)
    (x y : Fin n) (q d axis : Int) (positive : 0 < q)
    (horizontalCoordinate : target x = axis * q - d) (verticalCoordinate : target y = q) :
    readout q ((reduceIndependent basis independent).state.basis first x)
      ((reduceIndependent basis independent).state.basis first y) = d % q := by
  have nonzero : target ≠ 0 := by
    intro vanishes
    have coordinate := congrFun vanishes y
    rw [verticalCoordinate] at coordinate
    exact (ne_of_gt positive) coordinate
  exact signed_readout _ target x y q d axis positive horizontalCoordinate verticalCoordinate
    (source_direction_exposure basis independent first zero target member nonzero gap)

theorem source_finite_readout {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun i => rationalize (basis i)))
    (reference : State m n) (valid : Valid reference)
    (sameLattice : lattice basis = lattice reference.basis)
    (first referenceFirst : Fin m) (zero : first.val = 0) (referenceZero : referenceFirst.val = 0)
    (separated : ∀ i, 0 < i.val → alpha ^ (m - 1) *
      LllGramSchmidtUpdates62.norm (rationalize (reference.basis referenceFirst)) < reference.norms i)
    (x y : Fin n) (q d axis : Int) (positive : 0 < q)
    (horizontalCoordinate : reference.basis referenceFirst x = axis * q - d)
    (verticalCoordinate : reference.basis referenceFirst y = q) :
    readout q ((reduceIndependent basis independent).state.basis first x)
      ((reduceIndependent basis independent).state.basis first y) = d % q := by
  have member : reference.basis referenceFirst ∈ lattice basis := by
    rw [sameLattice]
    exact Submodule.subset_span ⟨referenceFirst, rfl⟩
  have gap : DirectionGap basis (reference.basis referenceFirst) := by
    intro competitor belongs outside
    rw [sameLattice] at belongs
    exact direction_gap_from_orthogonal reference valid referenceFirst referenceZero separated
      competitor belongs outside
  exact source_direction_readout basis independent first zero _ member gap x y q d axis
    positive horizontalCoordinate verticalCoordinate

theorem source_finite_canonical {m n : Nat} (basis : Fin m → Fin n → Int)
    (independent : LinearIndependent Rat (fun i => rationalize (basis i)))
    (reference : State m n) (valid : Valid reference)
    (sameLattice : lattice basis = lattice reference.basis)
    (first referenceFirst : Fin m) (zero : first.val = 0) (referenceZero : referenceFirst.val = 0)
    (separated : ∀ i, 0 < i.val → alpha ^ (m - 1) *
      LllGramSchmidtUpdates62.norm (rationalize (reference.basis referenceFirst)) < reference.norms i)
    (x y : Fin n) (q d axis : Int) (positive : 0 < q) (lower : 0 ≤ d) (upper : d < q)
    (horizontalCoordinate : reference.basis referenceFirst x = axis * q - d)
    (verticalCoordinate : reference.basis referenceFirst y = q) :
    readout q ((reduceIndependent basis independent).state.basis first x)
      ((reduceIndependent basis independent).state.basis first y) = d := by
  rw [source_finite_readout basis independent reference valid sameLattice first referenceFirst
    zero referenceZero separated x y q d axis positive horizontalCoordinate verticalCoordinate,
    Int.emod_eq_of_lt lower upper]

end Cryptopals.LllCompleteReadout62
