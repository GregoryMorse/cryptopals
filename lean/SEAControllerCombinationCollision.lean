import SEAControllerSignedIndices

set_option autoImplicit false

/-! The two source combination comprehensions and the signed-index loops
produce a full-point collision for the true curve order. -/
namespace Cryptopals.SEAControllerCombinationCollision

open SEAControllerCombinationList SEAControllerSignedIndices
open SEAControllerFallback SEAControllerTwoList

def SourceCollision {G : Type*} [AddCommGroup G]
    (point : G) (field actual trace modulus leftMod rightMod : Int)
    (leftValue rightValue leftInverse rightInverse : Int) : Prop :=
  let left := leftIndex leftValue trace (modulus * rightMod)
    leftInverse leftMod
  let right := rightIndex rightValue trace (modulus * leftMod)
    rightInverse rightMod
  let q := (field + 1 - trace) • point
  let g1 := (modulus * rightMod) • point
  let g2 := (modulus * leftMod) • point
  (actual = trace + modulus * (rightMod * left + leftMod * right) ∧
    q - left • g1 = right • g2) ∨
    (actual = trace + modulus * (rightMod * left + leftMod * right) -
        modulus * leftMod * rightMod ∧
      q - left • g1 = (right - rightMod) • g2)

/-- For source-shaped `_combinations` inputs, accepted true residues survive
both nested comprehensions.  The later centered/nonnegative index loops
then force a full-point collision for the actual trace.  This includes
all colliding left values, not just an arbitrarily chosen bucket entry. -/
theorem source_combination_lists_have_true_collision
    {G : Type*} [AddCommGroup G]
    (point : G) (field actual trace modulus bound : Int)
    (leftGroup rightGroup : List Observation)
    (groupInverse : Int → Int → Int)
    (leftInverse rightInverse : Int)
    (leftValid : ValidGroup actual groupInverse leftGroup 1)
    (rightValid : ValidGroup actual groupInverse rightGroup 1)
    (modulusPositive : 0 < modulus)
    (leftPositive : 0 < (combinations groupInverse leftGroup 1 [0]).1)
    (rightPositive : 0 < (combinations groupInverse rightGroup 1 [0]).1)
    (traceNonnegative : 0 ≤ trace) (traceUnder : trace < modulus)
    (coprimeLeft : modulus.natAbs.Coprime
      (combinations groupInverse leftGroup 1 [0]).1.natAbs)
    (coprimeRight :
      (modulus * (combinations groupInverse leftGroup 1 [0]).1).natAbs.Coprime
        (combinations groupInverse rightGroup 1 [0]).1.natAbs)
    (leftInverseCorrect :
      (modulus * (combinations groupInverse rightGroup 1 [0]).1) * leftInverse
        ≡ 1 [ZMOD (combinations groupInverse leftGroup 1 [0]).1])
    (rightInverseCorrect :
      (modulus * (combinations groupInverse leftGroup 1 [0]).1) * rightInverse
        ≡ 1 [ZMOD (combinations groupInverse rightGroup 1 [0]).1])
    (baseCorrect : actual % modulus = trace % modulus)
    (wide : 2 * bound < modulus *
      (combinations groupInverse leftGroup 1 [0]).1 *
      (combinations groupInverse rightGroup 1 [0]).1)
    (lower : -bound ≤ actual) (upper : actual ≤ bound)
    (order : (field + 1 - actual) • point = 0) :
    ∃ leftValue ∈ (combinations groupInverse leftGroup 1 [0]).2,
      ∃ rightValue ∈ (combinations groupInverse rightGroup 1 [0]).2,
        SourceCollision point field actual trace modulus
          (combinations groupInverse leftGroup 1 [0]).1
          (combinations groupInverse rightGroup 1 [0]).1
          leftValue rightValue leftInverse rightInverse := by
  let leftResult := combinations groupInverse leftGroup 1 [0]
  let rightResult := combinations groupInverse rightGroup 1 [0]
  obtain ⟨leftValue, leftMember, leftValueCorrect⟩ :=
    source_combinations_contain_actual actual groupInverse leftGroup leftValid
  obtain ⟨rightValue, rightMember, rightValueCorrect⟩ :=
    source_combinations_contain_actual actual groupInverse rightGroup rightValid
  let left := leftIndex leftValue trace (modulus * rightResult.1)
    leftInverse leftResult.1
  let right := rightIndex rightValue trace (modulus * leftResult.1)
    rightInverse rightResult.1
  have leftWindow := left_index_window leftValue trace
    (modulus * rightResult.1) leftInverse leftResult.1 leftPositive
  have rightWindow := right_index_window rightValue trace
    (modulus * leftResult.1) rightInverse rightResult.1 rightPositive
  have leftCanonical : leftValue % leftResult.1 = leftValue := by
    rw [← leftValueCorrect, Int.emod_emod]
  have rightCanonical : rightValue % rightResult.1 = rightValue := by
    rw [← rightValueCorrect, Int.emod_emod]
  have leftCorrect : actual % leftResult.1 =
      (trace + modulus * rightResult.1 * left) % leftResult.1 := by
    calc
      actual % leftResult.1 = leftValue := leftValueCorrect
      _ = leftValue % leftResult.1 := leftCanonical.symm
      _ = (trace + modulus * rightResult.1 * left) % leftResult.1 :=
        (left_index_matches_value leftValue trace
          (modulus * rightResult.1) leftInverse leftResult.1
          leftInverseCorrect).symm
  have rightCorrect : actual % rightResult.1 =
      (trace + modulus * leftResult.1 * right) % rightResult.1 := by
    calc
      actual % rightResult.1 = rightValue := rightValueCorrect
      _ = rightValue % rightResult.1 := rightCanonical.symm
      _ = (trace + modulus * leftResult.1 * right) % rightResult.1 :=
        (right_index_matches_value rightValue trace
          (modulus * leftResult.1) rightInverse rightResult.1
          rightInverseCorrect).symm
  have collision := signed_pair_has_true_witness point field actual trace
    modulus leftResult.1 rightResult.1 left right bound
    modulusPositive leftPositive rightPositive
    traceNonnegative traceUnder leftWindow.1 leftWindow.2
    rightWindow.1 rightWindow.2 coprimeLeft coprimeRight
    baseCorrect leftCorrect rightCorrect wide lower upper order
  exact ⟨leftValue, leftMember, rightValue, rightMember, collision⟩

end Cryptopals.SEAControllerCombinationCollision
