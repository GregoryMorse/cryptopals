import TwistPointSource60
import ConcreteProjectiveIntegerLadder
import TwistCoordinateFiber60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistPointExact60
open TwistParameters60 TwistPlan60 QuadraticTwistCount QuadraticTwistLadder
open QuadraticTwistProjective ConcreteCurve

abbrev Point := (shortCurve (shortA (178 : F) * 2^2) (shortB (178 : F) * 2^3)).Point

theorem cardinality : Nat.card Point = referenceCount := by
  change Nat.card (shortCurve (shortA (178 : F) * 2^2)
    (shortB (178 : F) * 2^3)).Point = 233970423115425145549737651362517029924
  rw [ConcreteChallenge60TwistCount.published_short_a,
    ConcreteChallenge60TwistCount.published_short_b]
  exact PublishedCurveOrdersCertified.all_published_orders.2.2.2.2

theorem integer_ladder (point : Point) (input scalar : Nat)
    (coordinate : groupU (178 : F) 2 point = some (input : F))
    (nonzero : (input : F) ≠ 0) (bounded : scalar < 2^width) :
    (ProjectiveIntegerLadder.ladder field 534 input scalar width : F) =
      TwistCoordinateFiber60.decoded (178 : F) 2 (scalar • point) := by
  calc
    _ = MontgomeryLadder.hostLadderX (534 : F) input scalar 128 :=
      ProjectiveIntegerLadder.ladder_field field 534 input scalar width
    _ = _ := ConcreteChallenge60TwistScalar.host_twist_ladder_all_bounded
      input point coordinate nonzero scalar 128 bounded

/-- Order is inferred from the computed cofactor, the actual group
cardinality and every prime-divisor screen. An x-only zero result alone
would be insufficient to prove a group period. -/
theorem admitted_exact (order : Nat) (factors : List Nat) (input : Nat)
    (positive : 0 < order) (divides : order ∣ referenceCount)
    (orderBound : order < 2^width) (cofactorBound : referenceCount / order < 2^width)
    (covers : ∀ prime : Nat, prime.Prime → prime ∣ order → prime ∈ factors)
    (admitted : TwistManualPredicate60.accepted referenceCount order factors input = true) :
    ∃ point : Point, addOrderOf point = order ∧
      groupU (178 : F) 2 point = some
        (TwistManualPredicate60.projected referenceCount order input : F) := by
  have conditions := of_decide_eq_true admitted
  change input % field ≠ 0 ∧ _ ∧ _ ∧ _ ∧ _ at conditions
  obtain ⟨inputNonzero, rejected, projectedNonzero, _, screens⟩ := conditions
  have noBase := (TwistManualPredicate60.root_rejected input).mp rejected
  obtain ⟨seed, _, geometry⟩ := ConcreteProjectiveIntegerLadder.twist_scalar_field input noBase
  let point : Point := (referenceCount / order) • seed
  have period : order • point = 0 := by
    change order • ((referenceCount / order) • seed) = 0
    rw [← mul_nsmul, Nat.div_mul_cancel divides, ← cardinality]
    exact card_nsmul_eq_zero'
  have projectedField : TwistCoordinateFiber60.decoded (178 : F) 2 point =
      (TwistManualPredicate60.projected referenceCount order input : F) :=
    (geometry (referenceCount / order) width cofactorBound).symm
  have projectedFieldNonzero :
      (TwistManualPredicate60.projected referenceCount order input : F) ≠ 0 := by
    intro zero
    apply projectedNonzero
    exact (TwistManualPredicate60.ladder_zero input (referenceCount / order)).mpr
      ((ProjectiveIntegerLadder.ladder_field field 534 input _ _).symm.trans zero)
  have coordinate : groupU (178 : F) 2 point = some
      (TwistManualPredicate60.projected referenceCount order input : F) := by
    cases found : groupU (178 : F) 2 point with
    | none =>
        have zero : (TwistManualPredicate60.projected referenceCount order input : F) = 0 := by
          simpa only [TwistCoordinateFiber60.decoded, found, Option.getD_none] using projectedField.symm
        exact (projectedFieldNonzero zero).elim
    | some value =>
        exact congrArg some (by simpa only [TwistCoordinateFiber60.decoded, found, Option.getD_some] using projectedField)
  refine ⟨point, ?_, coordinate⟩
  apply addOrderOf_eq_of_nsmul_and_div_prime_nsmul positive period
  intro prime isPrime divisor
  have screen := screens prime (covers prime isPrime divisor)
  intro zero
  have bounded : order / prime < 2^width := (Nat.div_le_self _ _).trans_lt orderBound
  have ladder := integer_ladder point (TwistManualPredicate60.projected referenceCount order input)
    (order / prime) coordinate projectedFieldNonzero bounded
  rw [zero] at ladder
  have fieldZero : (ProjectiveIntegerLadder.ladder field 534
      (TwistManualPredicate60.projected referenceCount order input) (order / prime) width : F) = 0 := ladder
  apply screen
  rw [ProjectiveIntegerLadder.ladder_value]
  have hostZero := (ProjectiveIntegerLadder.ladder_field field 534
    (TwistManualPredicate60.projected referenceCount order input) (order / prime) width).symm.trans fieldZero
  exact (ZMod.val_eq_zero _).mpr hostZero

theorem prime_source_exact (order : Nat) (member : order ∈ orders referenceCount)
    (point next : Nat) (returned : (TwistPointSource60.select referenceCount order [order]).1 = some (point,next)) :
    ∃ actual : Point, addOrderOf actual = order ∧ groupU (178 : F) 2 actual = some (point : F) := by
  obtain ⟨input, _, accepted, same⟩ := TwistPointSource60.returned_admitted _ _ _ point next returned
  rw [same]
  have admission := selected_admissions order member
  apply admitted_exact order [order] input (selected_primes order member).pos admission.1
    admission.2.2.2.1 admission.2.2.2.2 _ accepted
  intro prime primeIsPrime divisor
  have equal := (Nat.dvd_prime (selected_primes order member)).mp divisor
  rcases equal with one | same
  · exact (primeIsPrime.ne_one one).elim
  · simpa only [List.mem_singleton] using same

theorem combined_source_exact (point next : Nat)
    (returned : (TwistPointSource60.select referenceCount (modulus referenceCount)
      (orders referenceCount)).1 = some (point,next)) :
    ∃ actual : Point, addOrderOf actual = modulus referenceCount ∧
      groupU (178 : F) 2 actual = some (point : F) := by
  obtain ⟨input, _, accepted, same⟩ := TwistPointSource60.returned_admitted _ _ _ point next returned
  rw [same]
  have admission := combined_admission
  exact admitted_exact _ _ input (by rw [reference_modulus]; decide +kernel) admission.1
    admission.2.2.2.1 admission.2.2.2.2
    (fun prime isPrime divisor => (exact_prime_divisors prime isPrime).mp divisor) accepted

end Cryptopals.TwistPointExact60
