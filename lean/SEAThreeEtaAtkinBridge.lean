import SEAThreeEtaGenerated
import SEAEtaAtkinStoredFiber

set_option autoImplicit false

/-! The level-three generated eta fiber is now identified with its explicit
Hauptmodul polynomial. This module transports the accepted Atkin degree
certificate to that polynomial, over any extension field. It does not
identify a polynomial root with an actual cyclic isogeny kernel. -/
namespace Cryptopals.SEAThreeEtaAtkinBridge

open Polynomial Cryptopals.SEAEtaRelationSpecialization
open Cryptopals.SEAEtaHostFiberBridge Cryptopals.SEAEtaHostSpecialize
open Cryptopals.SEAAtkinDegreeController

/-- An extension-field root of the generated level-three fiber gives a
classical modular-polynomial partner. The root is automatically nonzero
in good characteristic; no kernel classification is used. -/
theorem explicit_root_phi3_over_extension
    (p : Nat) [Fact (Nat.Prime p)] (guard : 7 < p)
    (j : Int) (K : Type*) [Field K] [Algebra (ZMod p) K]
    (root : K)
    (rootOfExplicitFiber : aeval root
      (Cryptopals.SEAThreeEtaParameter.relationFiber (j : ZMod p)) = 0) :
    Cryptopals.SEAThreeModularPolynomial.phi3
      ((algebraMap (ZMod p) K) (j : ZMod p))
      (Cryptopals.SEAThreeEtaParameter.quotientJ root) = 0 := by
  let jK : K := (algebraMap (ZMod p) K) (j : ZMod p)
  have map36 : (algebraMap (ZMod p) K) (36 : ZMod p) = (36 : K) := by
    exact map_natCast (algebraMap (ZMod p) K) 36
  have map270 : (algebraMap (ZMod p) K) (270 : ZMod p) = (270 : K) := by
    exact map_natCast (algebraMap (ZMod p) K) 270
  have map756 : (algebraMap (ZMod p) K) (756 : ZMod p) = (756 : K) := by
    exact map_natCast (algebraMap (ZMod p) K) 756
  have map729 : (algebraMap (ZMod p) K) (729 : ZMod p) = (729 : K) := by
    exact map_natCast (algebraMap (ZMod p) K) 729
  have mappedRoot :
      (Cryptopals.SEAThreeEtaParameter.relationFiber jK).eval root = 0 := by
    simpa [jK, Cryptopals.SEAThreeEtaParameter.relationFiber,
      map36, map270, map756, map729] using
      rootOfExplicitFiber
  have constant : (729 : K) ≠ 0 := by
    intro zero
    have baseZero : (729 : ZMod p) = 0 :=
      (algebraMap (ZMod p) K).injective (by simpa [map729] using zero)
    exact Cryptopals.SEAThreeEtaGenerated.level_three_constant_nonzero p
      guard baseZero
  have nonzero := Cryptopals.SEAThreeEtaParameter.eta_fiber_root_nonzero
    root jK constant mappedRoot
  exact Cryptopals.SEAThreeEtaParameter.classical_phi3_of_eta_fiber_root
    root jK nonzero mappedRoot

theorem accepted_explicit_eta_root_orbit
    (p : Nat) [Fact (Nat.Prime p)] (guard : 7 < p)
    (coeff : Nat → Nat → Int)
    (base : ∀ k < Cryptopals.SEAEtaParameters.sourceV 3 + 2 + 2,
      coeff 0 k = if k = 0 then 1 else 0)
    (acceptedNewton : ∀ a k, 0 < a → a ≤ 3 + 1 →
      k < Cryptopals.SEAEtaParameters.sourceV 3 + 2 + 2 →
      Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
        (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3
          (Cryptopals.SEAEtaParameters.sourceV 3) a
          (Cryptopals.SEAEtaParameters.sourceV 3 + 2 + 2) k
          (fun b c => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
            (R := Int) 3 (Cryptopals.SEAEtaParameters.sourceS 3)
            (Cryptopals.SEAEtaParameters.sourceV 3) b
            (Cryptopals.SEAEtaParameters.sourceV 3 + 2 + 2) c) coeff)) a =
            some (coeff a k))
    (j : Int) (order : Nat)
    (acceptedOrder : sourceDegreeModel p 3
      (specializeRows p j
        (storedRows 4 (sourceWidth 3)
          (integerRow 3 coeff))) = some order)
    (K : Type*) [Field K] [Algebra (ZMod p) K]
    (root : K)
    (rootOfExplicitFiber : aeval root
      (Cryptopals.SEAThreeEtaParameter.relationFiber (j : ZMod p)) = 0) :
    Function.minimalPeriod (fun x : K => x ^ Nat.card (ZMod p)) root =
      order := by
  letI : Fact (Nat.Prime 3) := ⟨by decide⟩
  have baseFixed : ∀ k < 5, coeff 0 k = if k = 0 then 1 else 0 := by
    intro k inside
    exact base k (by simpa [Cryptopals.SEAThreeEtaGenerated.source_v_three]
      using inside)
  have acceptedFixed : ∀ a k, 0 < a → a ≤ 4 → k < 5 →
      Cryptopals.SEAEtaWeightedNewtonSpecialization.checkedDivide
        (-(Cryptopals.SEAEtaPhase.hostNewtonTotal 3 1 a 5
          k (fun b c => Cryptopals.SEAEtaFiniteHostLoop.finiteTargetCell
            (R := Int) 3 6 1 b 5 c) coeff)) a = some (coeff a k) := by
    intro a k positive bound inside
    simpa [Cryptopals.SEAThreeEtaGenerated.source_v_three,
      Cryptopals.SEAThreeEtaGenerated.source_s_three] using
      (acceptedNewton a k positive (by omega)
        (by simpa [Cryptopals.SEAThreeEtaGenerated.source_v_three]
          using inside))
  have fiber := Cryptopals.SEAThreeEtaGenerated.checked_field_fiber_eq_relation
    p guard coeff baseFixed acceptedFixed j
  have rootOfGeneratedFiber : aeval root
      (assembledFiber 4 (sourceWidth 3) (fieldRow p 3 2) (j : ZMod p)) = 0 := by
    rw [fiber]
    exact rootOfExplicitFiber
  exact Cryptopals.SEAEtaAtkinStoredFiber.accepted_stored_fiber_root_orbit
    p 3 2 (by simpa using guard) coeff base acceptedNewton j order
    acceptedOrder K root rootOfGeneratedFiber

end Cryptopals.SEAThreeEtaAtkinBridge
