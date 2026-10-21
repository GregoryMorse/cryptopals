import SEAControllerMatchScan

set_option autoImplicit false

/-! End-to-end mathematical early-return path: the two host-style CRT
combination lists, signed indices, full-point matching, and singleton
selection.  Literal mutable dictionary/budget refinement remains separate. -/
namespace Cryptopals.SEAControllerEarlyReturn

open SEAControllerCombinationList SEAControllerCombinationCollision
open SEAControllerMatchScan SEAControllerFallback

def sourceResults {G : Type*} [AddCommGroup G] [DecidableEq G]
    (point : G) (field trace modulus bound : Int)
    (leftGroup rightGroup : List Observation)
    (groupInverse : Int → Int → Int)
    (leftInverse rightInverse : Int) : List Int :=
  let leftOutput := combinations groupInverse leftGroup 1 [0]
  let rightOutput := combinations groupInverse rightGroup 1 [0]
  fullMatches
    ((field + 1 - trace) • point)
    ((modulus * rightOutput.1) • point)
    ((modulus * leftOutput.1) • point)
    trace modulus leftOutput.1 rightOutput.1 bound
    (leftRepresentatives leftOutput.2 trace modulus rightOutput.1
      leftInverse leftOutput.1)
    (rightRepresentatives rightOutput.2 trace modulus leftOutput.1
      rightInverse rightOutput.1)

/-- If a complete two-list scan returns a singleton, that value is the
actual curve trace.  Candidate-list retention and integer inverse laws
are explicit premises; no random-point success or distinct-key bucket
assumption is used. -/
theorem unique_source_scan_returns_actual
    {G : Type*} [AddCommGroup G] [DecidableEq G]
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
    (order : (field + 1 - actual) • point = 0)
    (selected : Int)
    (unique : (sourceResults point field trace modulus bound
      leftGroup rightGroup groupInverse leftInverse rightInverse).toFinset =
        {selected}) :
    selected = actual := by
  have witness := source_combination_lists_have_true_collision point field
    actual trace modulus bound leftGroup rightGroup groupInverse
    leftInverse rightInverse leftValid rightValid modulusPositive
    leftPositive rightPositive traceNonnegative traceUnder coprimeLeft
    coprimeRight leftInverseCorrect rightInverseCorrect baseCorrect
    wide lower upper order
  have included := full_scan_contains_true_from_lists point field actual
    trace modulus
    (combinations groupInverse leftGroup 1 [0]).1
    (combinations groupInverse rightGroup 1 [0]).1 bound
    (combinations groupInverse leftGroup 1 [0]).2
    (combinations groupInverse rightGroup 1 [0]).2
    leftInverse rightInverse witness lower upper
  exact unique_complete_scan_is_actual actual selected _
    (by simpa only [sourceResults] using included) unique

end Cryptopals.SEAControllerEarlyReturn
