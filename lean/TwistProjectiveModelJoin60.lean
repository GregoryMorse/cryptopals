import TwistUniformFunctionModel60
import TwistCoordinateScan60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistProjectiveModelJoin60

open TwistCoordinateFiber60

variable {K : Type} [Field K] [DecidableEq K] (c d : K)

def reducedCoordinate (encode : K → Nat) : Nat → Point c d → Nat :=
  fun _order point => encode (decoded c d point)

/-- The three coordinate premises of the finite readout follow from the
projective group law, odd subgroup orders, and an injective field encoding. -/
theorem projective_coordinate_facts
    (encode : K → Nat) (injective : Function.Injective encode)
    (field secret : Nat) (encodeBound : ∀ value, encode value < field)
    (base : Nat → Point c d) (unit : d ≠ 0)
    (exactOrder : ∀ order ∈ TwistSignedCRT.factors,
      addOrderOf (base order) = order) :
    (∀ order ∈ TwistSignedCRT.factors,
      ∀ point, reducedCoordinate c d encode order (-point) =
        reducedCoordinate c d encode order point) ∧
    (∀ order ∈ TwistSignedCRT.factors,
      ∀ point, reducedCoordinate c d encode order point < field) ∧
    (∀ order ∈ TwistSignedCRT.factors,
      ∀ guess < TwistReadoutScan60.halfBudget order,
        guess ≠ TwistUnsignedOracle.unsignedResidue order secret →
          reducedCoordinate c d encode order (guess • base order) ≠
            reducedCoordinate c d encode order (secret • base order)) := by
  have positive : ∀ order ∈ TwistSignedCRT.factors, 0 < order := by decide
  have odd : ∀ order ∈ TwistSignedCRT.factors, order % 2 = 1 := by decide
  refine ⟨?_, ?_, ?_⟩
  · intro order _ point
    exact congrArg encode (decoded_neg c d point)
  · intro order _ point
    exact encodeBound (decoded c d point)
  · intro order member guess within wrong same
    have coordinateDifferent := TwistCoordinateScan60.wrong_half_coordinate
      c d (base order) order secret guess unit
      (positive order member) (odd order member) (exactOrder order member)
      (by simpa only [TwistReadoutScan60.halfBudget] using within) wrong
    exact coordinateDifferent (injective same)

theorem projective_model_readout_128
    (encode : K → Nat) (injective : Function.Injective encode)
    (field secret : Nat) (fieldLarge : 1 < field)
    (encodeBound : ∀ value, encode value < field)
    (base : Nat → Point c d) (unit : d ≠ 0)
    (exactOrder : ∀ order ∈ TwistSignedCRT.factors,
      addOrderOf (base order) = order) :
    ((TwistFiniteReadoutEvent60.scanBad base
        (TwistDerivedEvent60.derivedTag (reducedCoordinate c d encode)
          (TwistUniformFunctionModel60.uniformDerive field)
          (TwistUniformFunctionModel60.uniformTag field))
        (TwistDerivedEvent60.observed base (reducedCoordinate c d encode)
          (TwistUniformFunctionModel60.uniformDerive field)
          (TwistUniformFunctionModel60.uniformTag field) secret) secret) ∪
      TwistDerivedEvent60.parityBad
        (TwistUniformFunctionModel60.uniformDerive field)
        (TwistUniformFunctionModel60.uniformTag field)).card * 2 ^ 128 ≤
          Fintype.card (TwistUniformFunctionModel60.UniformSample field) ∧
      ∀ sample ∉
        (TwistFiniteReadoutEvent60.scanBad base
          (TwistDerivedEvent60.derivedTag (reducedCoordinate c d encode)
            (TwistUniformFunctionModel60.uniformDerive field)
            (TwistUniformFunctionModel60.uniformTag field))
          (TwistDerivedEvent60.observed base (reducedCoordinate c d encode)
            (TwistUniformFunctionModel60.uniformDerive field)
            (TwistUniformFunctionModel60.uniformTag field) secret) secret) ∪
          TwistDerivedEvent60.parityBad
            (TwistUniformFunctionModel60.uniformDerive field)
            (TwistUniformFunctionModel60.uniformTag field),
        (TwistReadoutScan60.collect
          (TwistFiniteReadoutEvent60.guessTag base
            (TwistDerivedEvent60.derivedTag (reducedCoordinate c d encode)
              (TwistUniformFunctionModel60.uniformDerive field)
              (TwistUniformFunctionModel60.uniformTag field)) sample)
          (TwistDerivedEvent60.observed base (reducedCoordinate c d encode)
            (TwistUniformFunctionModel60.uniformDerive field)
            (TwistUniformFunctionModel60.uniformTag field) secret sample)
          TwistSignedCRT.factors).1 =
            some (TwistReadoutScan60.unsignedRecords secret TwistSignedCRT.factors) ∧
        secret % 37220200115549684379403037 ∈
          SignedCrtRepresentatives.rawRepresentatives
            (TwistReadoutScan60.unsignedRecords secret TwistSignedCRT.factors) ∧
        (SignedCrtRepresentatives.rawRepresentatives
          (TwistReadoutScan60.unsignedRecords secret TwistSignedCRT.factors)).length ≤
            128 ∧
        (TwistReadoutScan60.collect
          (TwistFiniteReadoutEvent60.guessTag base
            (TwistDerivedEvent60.derivedTag (reducedCoordinate c d encode)
              (TwistUniformFunctionModel60.uniformDerive field)
              (TwistUniformFunctionModel60.uniformTag field)) sample)
          (TwistDerivedEvent60.observed base (reducedCoordinate c d encode)
            (TwistUniformFunctionModel60.uniformDerive field)
            (TwistUniformFunctionModel60.uniformTag field) secret sample)
          TwistSignedCRT.factors).2 ≤ 1417913 := by
  have facts := projective_coordinate_facts c d encode injective field secret
    encodeBound base unit exactOrder
  exact (TwistUniformFunctionModel60.model_seven_factor_readout_128
    base (reducedCoordinate c d encode) secret field fieldLarge exactOrder
    facts.1 facts.2.1 facts.2.2)

end Cryptopals.TwistProjectiveModelJoin60
