import SEAAtkinComposeWork
import SEAAtkinComposeCellMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Literal whole-Horner agreement with the proved integer composition.
The reciprocal invariant is propagated through actual preceding cells. -/
namespace Cryptopals.SEAAtkinComposeMeaning

open Polynomial SchoofIntBridge SchoofTorsionRing SchoofCanonicalCoefficients
open SchoofFixedCanonicalArrays SchoofModularProductWork

theorem erases (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial value coefficients : List Int)
    (cache : Cache) (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    (SEAAtkinComposeWork.compute host p initial value coefficients cache).value=
      SEAAtkinIntegerCompose.integerCompose p initial value coefficients := by
  induction coefficients generalizing cache with
  | nil => rfl
  | cons coefficient rest ih =>
      let before := SEAAtkinComposeWork.run host p initial value rest cache
      have previous : before.value=SEAAtkinIntegerCompose.integerCompose p initial value rest := ih cache correct
      have cacheCorrect : Reciprocal p initial before.state := SEAAtkinComposeWork.reciprocal_preserved host p initial value rest cache correct
      change (SEAAtkinComposeCellWork.step host p initial before.value value coefficient before.state).value=_
      rw [SEAAtkinComposeCellMeaning.erases host p initial before.value value coefficient before.state valid cacheCorrect,previous]
      rfl

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (initial value coefficients : List Int)
    (left right : Cache) (valid : Canonical p initial) (leftCorrect : Reciprocal p initial left) (rightCorrect : Reciprocal p initial right) :
    (SEAAtkinComposeWork.compute false p initial value coefficients left).value=
      (SEAAtkinComposeWork.compute true p initial value coefficients right).value := by
  rw [erases false p initial value coefficients left valid leftCorrect,erases true p initial value coefficients right valid rightCorrect]

theorem at_root (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial value coefficients : List Int)
    (cache : Cache) (valid : Canonical p initial) (correct : Reciprocal p initial cache)
    (K : Type*) [Field K] [Algebra (ZMod p) K] (root : K) (zero : aeval root (denote p (initial++[1]))=0) :
    aeval root (denote p (SEAAtkinComposeWork.compute host p initial value coefficients cache).value)=
      aeval (aeval root (denote p value)) (denote p coefficients) := by
  rw [erases host p initial value coefficients cache valid correct]
  exact SEAAtkinIntegerCompose.integer_compose_at_root p K initial value coefficients root zero

theorem polynomial (host : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial value coefficients : List Int)
    (cache : Cache) (valid : Canonical p initial) (correct : Reciprocal p initial cache) :
    denote p (SEAAtkinComposeWork.compute host p initial value coefficients cache).value=
      SEAAtkinComposition.composeReduced (denote p (initial++[1])) (denote p value) (castCoefficients p coefficients) := by
  rw [erases host p initial value coefficients cache valid correct]
  exact SEAAtkinIntegerCompose.integer_compose_refines_reduced p initial value coefficients

end Cryptopals.SEAAtkinComposeMeaning
