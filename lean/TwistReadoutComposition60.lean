import TwistReadoutScan60
import TwistSignedCRT

set_option autoImplicit false

/-! The finite group scan and signed-congruence enumeration use the same
observed residues. This theorem joins their exact mathematical contracts;
collision separation is an explicit hypothesis. -/
namespace Cryptopals.TwistReadoutComposition60

open TwistReadoutScan60

theorem collected_signed_class_complete
    {G : Type} [AddCommGroup G] {Tag : Type} [DecidableEq Tag]
    (base : Nat → G) (tag : Nat → G → Tag) (observed : Nat → Tag)
    (orders : List Nat) (secret : Nat)
    (nonempty : orders ≠ [])
    (positive : ∀ order ∈ orders, 0 < order)
    (exactOrder : ∀ order ∈ orders, addOrderOf (base order) = order)
    (tagNeg : ∀ order ∈ orders, ∀ point, tag order (-point) = tag order point)
    (honest : ∀ order ∈ orders, observed order = tag order (secret • base order))
    (separated : ∀ order ∈ orders, ∀ guess < halfBudget order,
      guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
        tag order (guess • base order) ≠ observed order) :
    let guessTag : Nat → Nat → Tag := fun order guess => tag order (guess • base order)
    (collect guessTag observed orders).1 = some (unsignedRecords secret orders) ∧
    secret % orders.foldl Nat.lcm 1 ∈
      SignedCrtRepresentatives.rawRepresentatives (unsignedRecords secret orders) ∧
    (SignedCrtRepresentatives.rawRepresentatives
      (unsignedRecords secret orders)).length ≤ 2 ^ orders.length ∧
    (collect guessTag observed orders).2 ≤ (orders.map halfBudget).sum := by
  let guessTag : Nat → Nat → Tag := fun order guess => tag order (guess • base order)
  have scans : ∀ order ∈ orders,
      (scanFrom (guessTag order) (observed order) (halfBudget order) 0).1 =
        some (TwistUnsignedOracle.unsignedResidue order secret) := by
    intro order present
    exact group_scan_unsigned (base order) order secret (tag order) (observed order)
      (positive order present) (exactOrder order present)
      (tagNeg order present) (honest order present)
      (separated order present)
  have gathered : (collect guessTag observed orders).1 =
      some (unsignedRecords secret orders) := by
    simpa only [unsignedRecords] using
      (collection_from_scans guessTag observed orders
        (fun order => TwistUnsignedOracle.unsignedResidue order secret) scans)
  exact ⟨gathered,
    raw_representatives_complete secret orders nonempty positive,
    actual_branch_budget guessTag observed orders
      (unsignedRecords secret orders) gathered,
    collection_work guessTag observed orders⟩

theorem seven_factor_period :
    TwistSignedCRT.factors.foldl Nat.lcm 1 =
      37220200115549684379403037 := by decide

theorem seven_factor_scan_budget :
    (TwistSignedCRT.factors.map halfBudget).sum = 1417913 := by decide

/-- The seven recorded pairwise-coprime factors yield at most 128 signed
    representatives. Positivity follows from the verified factor list. -/
theorem seven_factor_signed_class_complete
    {G : Type} [AddCommGroup G] {Tag : Type} [DecidableEq Tag]
    (base : Nat → G) (tag : Nat → G → Tag) (observed : Nat → Tag)
    (secret : Nat)
    (exactOrder : ∀ order ∈ TwistSignedCRT.factors,
      addOrderOf (base order) = order)
    (tagNeg : ∀ order ∈ TwistSignedCRT.factors,
      ∀ point, tag order (-point) = tag order point)
    (honest : ∀ order ∈ TwistSignedCRT.factors,
      observed order = tag order (secret • base order))
    (separated : ∀ order ∈ TwistSignedCRT.factors,
      ∀ guess < halfBudget order,
      guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
        tag order (guess • base order) ≠ observed order) :
    let guessTag : Nat → Nat → Tag := fun order guess => tag order (guess • base order)
    (collect guessTag observed TwistSignedCRT.factors).1 =
      some (unsignedRecords secret TwistSignedCRT.factors) ∧
    secret % 37220200115549684379403037 ∈
      SignedCrtRepresentatives.rawRepresentatives
        (unsignedRecords secret TwistSignedCRT.factors) ∧
    (SignedCrtRepresentatives.rawRepresentatives
      (unsignedRecords secret TwistSignedCRT.factors)).length ≤ 128 ∧
    (collect guessTag observed TwistSignedCRT.factors).2 ≤ 1417913 := by
  have positive : ∀ order ∈ TwistSignedCRT.factors, 0 < order := by
    intro order present
    exact Nat.pos_of_ne_zero (TwistSignedCRT.factors_nonzero order present)
  have result := collected_signed_class_complete base tag observed
    TwistSignedCRT.factors secret (by decide) positive exactOrder tagNeg honest separated
  have count : 2 ^ TwistSignedCRT.factors.length = 128 := by decide
  simpa only [count, seven_factor_period, seven_factor_scan_budget] using result

end Cryptopals.TwistReadoutComposition60
