import SEAVeluAcceptedSourceTarget
import SEAVeluGenericActualTargetCurve

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! The accepted host-shaped Elkies kernel's integer Newton target is the
coefficient triple of the *actual* extension-field Vélu quotient. The
generic quotient identity supplies the formerly missing geometric step;
the integer-to-root-sum bridge supplies the exact source arithmetic. -/
namespace Cryptopals.SEAVeluAcceptedActualTarget

open Polynomial
open SchoofTorsionRing (fromCoefficients)
open SchoofIntBridge SchoofDivisionSource
open SEAElkiesSourceBranchTrace SchoofSplitTermination
open SEAElkiesSourceFactorAcceptance SEAElkiesCyclicKernel
open SEAVeluSourceArrayHead SEAVeluTargetMap
open SEAVeluIntegerTargetBridge SEAVeluAcceptedSourceTarget
open SEAVeluGenericActualTargetCurve
open WeierstrassCurve.Affine

theorem extension_denominators_nonzero
    (p : Nat) [Fact (Nat.Prime p)]
    {E : Type} [Field E] [Algebra (ZMod p) E]
    (limit : Nat) (bound : limit < p) :
    ∀ i < limit, ((i + 1 : Nat) : E) ≠ 0 := by
  intro i hi
  have hbase : ((i + 1 : Nat) : ZMod p) ≠ 0 := by
    intro hz
    have dvd : p ∣ i + 1 := (ZMod.natCast_eq_zero_iff (i + 1) p).mp hz
    have le : p ≤ i + 1 := Nat.le_of_dvd (by omega) dvd
    omega
  have hinj : Function.Injective (algebraMap (ZMod p) E) :=
    (algebraMap (ZMod p) E).injective
  have hcast := hinj.ne hbase
  simpa only [map_natCast, map_zero] using hcast

theorem accepted_source_integer_target_is_actual_quotient
    (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int)
    {E : Type} [Field E] [DecidableEq E] [IsAlgClosed E]
    [Algebra (ZMod p) E]
    [(QuadraticTwistCount.shortCurve
      (algebraMap (ZMod p) E (a : ZMod p))
      (algebraMap (ZMod p) E (b : ZMod p))).IsElliptic]
    (initial : List Int)
    (bound : max 7 (2 * initial.length + 1) < p)
    (prime : Nat.Prime (2 * initial.length + 1))
    (coefficients : List Int)
    (divisionReturned : divisionPolynomial p a b
      (2 * initial.length + 1) = some coefficients)
    (remainderZero :
      (sourceDivisionResult p initial coefficients 1 1
        (by simp)).2 = [])
    (attempt : ∀ component : RuntimeComponent (ZMod p),
      RuntimeAttempt (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        component)
    (leafTranscript : ∀ component residue,
      attempt component = RuntimeAttempt.result residue →
        SourceLeafTranscript (a : ZMod p) (b : ZMod p) component
          initial.length (castCoefficients p initial).reverse)
    (residue : Nat)
    (accepted : retryTrace
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) attempt
        ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩ =
          some residue) :
    ∃ P : (QuadraticTwistCount.shortCurve
        (algebraMap (ZMod p) E (a : ZMod p))
        (algebraMap (ZMod p) E (b : ZMod p))).Point,
      ∃ order : addOrderOf P = 2 * initial.length + 1,
        let C := QuadraticTwistCount.shortCurve
          (algebraMap (ZMod p) E (a : ZMod p))
          (algebraMap (ZMod p) E (b : ZMod p))
        let e := Point.equivBaseChangeSelf C
        letI := cyclicFintype (e P) initial.length (by simpa using order)
        let W := veluCurve C (AddSubgroup.zmultiples (e P))
        let roots := (Finset.univ.toList : List (Fin initial.length)).map
          (fun i => Point.xCoord (halfPoint (e P) initial.length i))
        let t : E := 6 * (roots.map (fun u => u ^ 2)).sum +
          2 * algebraMap (ZMod p) E (a : ZMod p) * initial.length
        let w : E := 10 * (roots.map (fun u => u ^ 3)).sum +
          6 * algebraMap (ZMod p) E (a : ZMod p) * roots.sum +
          4 * algebraMap (ZMod p) E (b : ZMod p) * initial.length
        mapTarget (algebraMap (ZMod p) E)
            (castTarget p (integerTarget p a b (initial ++ [1]))) =
          (W.a₄, W.a₆, roots.sum) ∧
        W = QuadraticTwistCount.shortCurve
          (algebraMap (ZMod p) E (a : ZMod p) - 5 * t)
          (algebraMap (ZMod p) E (b : ZMod p) - 7 * w) := by
  let f := algebraMap (ZMod p) E
  have largeField : 3 < p := by omega
  have positive : 0 < initial.length := by
    have := prime.one_lt
    omega
  have denominators : ∀ i < max 7 (2 * initial.length + 1),
      ((i + 1 : Nat) : E) ≠ 0 :=
    extension_denominators_nonzero p
      (max 7 (2 * initial.length + 1)) bound
  have twoNonzero : (2 : E) ≠ 0 := by
    simpa using denominators 1 (by omega)
  obtain ⟨P, order, target⟩ :=
    accepted_source_extension_target_matches_kernel_sums
      p a b largeField f twoNonzero initial positive prime
      coefficients divisionReturned remainderZero attempt leafTranscript
      residue accepted
  let C := QuadraticTwistCount.shortCurve (f (a : ZMod p))
    (f (b : ZMod p))
  let e := Point.equivBaseChangeSelf C
  have orderE : addOrderOf (e P) = 2 * initial.length + 1 := by
    simpa only [AddEquiv.addOrderOf_eq] using order
  letI := cyclicFintype (e P) initial.length orderE
  let W := veluCurve C (AddSubgroup.zmultiples (e P))
  have coeff := actual_velu_curve_coefficients_at_limit
    (f (a : ZMod p)) (f (b : ZMod p)) (e P)
    initial.length (max 7 (2 * initial.length + 1)) (by omega)
    orderE twoNonzero denominators
  have curve := actual_velu_curve_eq_root_sum_target_at_limit
    (f (a : ZMod p)) (f (b : ZMod p)) (e P)
    initial.length (max 7 (2 * initial.length + 1)) (by omega)
    orderE twoNonzero denominators
  refine ⟨P, order, ?_⟩
  dsimp only [C, e] at target coeff curve ⊢
  constructor
  · rw [coeff.1, coeff.2]
    exact target
  · exact curve

/-- An eta proposal that passes the hosts' independent integer Newton
comparison is the actual quotient target of the accepted kernel. This is
soundness of an accepted proposal; it does not assert that eta produces one. -/
theorem checked_eta_proposal_is_actual_quotient
    (p : Nat) [Fact (Nat.Prime p)]
    (a b : Int)
    {E : Type} [Field E] [DecidableEq E] [IsAlgClosed E]
    [Algebra (ZMod p) E]
    [(QuadraticTwistCount.shortCurve
      (algebraMap (ZMod p) E (a : ZMod p))
      (algebraMap (ZMod p) E (b : ZMod p))).IsElliptic]
    (initial : List Int)
    (bound : max 7 (2 * initial.length + 1) < p)
    (prime : Nat.Prime (2 * initial.length + 1))
    (coefficients : List Int)
    (divisionReturned : divisionPolynomial p a b
      (2 * initial.length + 1) = some coefficients)
    (remainderZero :
      (sourceDivisionResult p initial coefficients 1 1
        (by simp)).2 = [])
    (attempt : ∀ component : RuntimeComponent (ZMod p),
      RuntimeAttempt (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p))
        component)
    (leafTranscript : ∀ component residue,
      attempt component = RuntimeAttempt.result residue →
        SourceLeafTranscript (a : ZMod p) (b : ZMod p) component
          initial.length (castCoefficients p initial).reverse)
    (residue : Nat)
    (accepted : retryTrace
      (SchoofTorsionRing.cubic (a : ZMod p) (b : ZMod p)) attempt
        ⟨fromCoefficients (castCoefficients p (initial ++ [1])), none⟩ =
          some residue)
    (etaProposal : Prod (ZMod p) (Prod (ZMod p) (ZMod p)))
    (checked : etaProposal =
      castTarget p (integerTarget p a b (initial ++ [1]))) :
    ∃ P : (QuadraticTwistCount.shortCurve
        (algebraMap (ZMod p) E (a : ZMod p))
        (algebraMap (ZMod p) E (b : ZMod p))).Point,
      ∃ order : addOrderOf P = 2 * initial.length + 1,
        let C := QuadraticTwistCount.shortCurve
          (algebraMap (ZMod p) E (a : ZMod p))
          (algebraMap (ZMod p) E (b : ZMod p))
        let e := Point.equivBaseChangeSelf C
        letI := cyclicFintype (e P) initial.length (by simpa using order)
        let W := veluCurve C (AddSubgroup.zmultiples (e P))
        let roots := (Finset.univ.toList : List (Fin initial.length)).map
          (fun i => Point.xCoord (halfPoint (e P) initial.length i))
        let t : E := 6 * (roots.map (fun u => u ^ 2)).sum +
          2 * algebraMap (ZMod p) E (a : ZMod p) * initial.length
        let w : E := 10 * (roots.map (fun u => u ^ 3)).sum +
          6 * algebraMap (ZMod p) E (a : ZMod p) * roots.sum +
          4 * algebraMap (ZMod p) E (b : ZMod p) * initial.length
        mapTarget (algebraMap (ZMod p) E) etaProposal =
          (W.a₄, W.a₆, roots.sum) ∧
        W = QuadraticTwistCount.shortCurve
          (algebraMap (ZMod p) E (a : ZMod p) - 5 * t)
          (algebraMap (ZMod p) E (b : ZMod p) - 7 * w) := by
  obtain ⟨P, order, h⟩ :=
    accepted_source_integer_target_is_actual_quotient
      (E := E) p a b initial bound prime coefficients divisionReturned remainderZero
      attempt leafTranscript residue accepted
  refine ⟨P, order, ?_⟩
  simpa only [checked] using h

end Cryptopals.SEAVeluAcceptedActualTarget
