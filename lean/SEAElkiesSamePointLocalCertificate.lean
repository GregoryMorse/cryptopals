import SEAElkiesSamePointHost

set_option autoImplicit false

/-! Only the four operands that the source comparison can visit require
zero-test certificates. In particular, a signed candidate comparison does
not need a universal callback for arbitrary quotient-ring expressions. -/
namespace Cryptopals.SEAElkiesSamePointLocalCertificate

open Polynomial SchoofPairProjective
open SchoofTorsionRing (Pair)
open SEAElkiesSourceBranchTrace SEAElkiesSourceSamePointTrace

theorem same_trace_of_four_certificates
    {F : Type*} [Field F]
    (psi f : F[X])
    (zero : Pair F[X] → Option Bool)
    (left right : RawPoint (K := F)) (result : Bool)
    (leftCertified : ∀ bit, zero left.z = some bit →
      ValueDecision psi f left.z bit)
    (rightCertified : ∀ bit, zero right.z = some bit →
      ValueDecision psi f right.z bit)
    (xCertified : ∀ bit,
      zero (qsameCrossX psi f left right) = some bit →
      ValueDecision psi f (qsameCrossX psi f left right) bit)
    (yCertified : ∀ bit,
      zero (qsameCrossY psi f left right) = some bit →
      ValueDecision psi f (qsameCrossY psi f left right) bit)
    (returned : SEAElkiesSamePointHost.sourceSameReturn psi f zero
      left right = some result) :
    SameTrace psi f left right result := by
  classical
  let visited : Pair F[X] → Prop := fun value =>
    value = left.z ∨ value = right.z ∨
      value = qsameCrossX psi f left right ∨
      value = qsameCrossY psi f left right
  let restricted : Pair F[X] → Option Bool := fun value =>
    if visited value then zero value else none
  have atVisited (value : Pair F[X]) (member : visited value) :
      restricted value = zero value := by
    simp [restricted, member]
  have restrictReturn : SEAElkiesSamePointHost.sourceSameReturn
      psi f restricted left right =
        SEAElkiesSamePointHost.sourceSameReturn psi f zero left right := by
    unfold SEAElkiesSamePointHost.sourceSameReturn
    rw [atVisited left.z (Or.inl rfl)]
    rw [atVisited right.z (Or.inr (Or.inl rfl))]
    rw [atVisited (qsameCrossX psi f left right)
      (Or.inr (Or.inr (Or.inl rfl)))]
    rw [atVisited (qsameCrossY psi f left right)
      (Or.inr (Or.inr (Or.inr rfl)))]
  have restrictedCertified : ∀ value bit,
      restricted value = some bit → ValueDecision psi f value bit := by
    intro value bit call
    by_cases member : visited value
    · have original : zero value = some bit := by
        simpa [restricted, member] using call
      rcases member with left | right | x | y
      · subst value
        exact leftCertified bit original
      · subst value
        exact rightCertified bit original
      · subst value
        exact xCertified bit original
      · subst value
        exact yCertified bit original
    · simp [restricted, member] at call
  exact SEAElkiesSamePointHost.same_trace_of_return psi f restricted
    restrictedCertified left right result (restrictReturn ▸ returned)

end Cryptopals.SEAElkiesSamePointLocalCertificate
