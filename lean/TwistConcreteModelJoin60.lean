import TwistProjectiveModelJoin60
import TwistPointExact60

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.TwistConcreteModelJoin60

open TwistPointExact60 TwistPlan60 TwistParameters60 ConcreteCurve

theorem factor_source_exact (order : Nat)
    (member : order ∈ TwistSignedCRT.factors) :
    ∃ point : TwistPointExact60.Point, addOrderOf point = order := by
  have inPlan : order ∈ orders referenceCount := by
    rw [reference_orders]
    simpa only [TwistSignedCRT.factors] using member
  obtain ⟨⟨input, next⟩, returned, _⟩ :=
    TwistPointSource60.prime_sources order inPlan
  obtain ⟨point, exactOrder, _⟩ :=
    TwistPointExact60.prime_source_exact order inPlan input next returned
  exact ⟨point, exactOrder⟩

noncomputable def selectedBase (order : Nat) : TwistPointExact60.Point :=
  if member : order ∈ TwistSignedCRT.factors then
    Classical.choose (factor_source_exact order member)
  else 0

theorem selected_base_exact : ∀ order ∈ TwistSignedCRT.factors,
    addOrderOf (selectedBase order) = order := by
  intro order member
  have chosen := Classical.choose_spec (factor_source_exact order member)
  simpa only [selectedBase, member, ↓reduceDIte] using chosen

theorem field_encoding_facts :
    Function.Injective (fun value : F => value.val) ∧
    (∀ value : F, value.val < field) ∧
    (2 : F) ≠ 0 ∧ 1 < field := by
  refine ⟨ZMod.val_injective _, ?_, ?_, ?_⟩
  · intro value
    exact ZMod.val_lt value
  · decide
  · decide

abbrev selectedCoordinate : Nat → TwistPointExact60.Point → Nat :=
  TwistProjectiveModelJoin60.reducedCoordinate
    (178 : F) 2 (fun value : F => value.val)

abbrev modelDerive := TwistUniformFunctionModel60.uniformDerive field
abbrev modelTagFunction := TwistUniformFunctionModel60.uniformTag field

abbrev derivedTag :
    TwistUniformFunctionModel60.UniformSample field → Nat →
      TwistPointExact60.Point → Fin (2 ^ 256) :=
  TwistDerivedEvent60.derivedTag selectedCoordinate modelDerive modelTagFunction

noncomputable abbrev observedTag (secret : Nat) :
    TwistUniformFunctionModel60.UniformSample field → Nat → Fin (2 ^ 256) :=
  TwistDerivedEvent60.observed selectedBase selectedCoordinate
    modelDerive modelTagFunction secret

noncomputable def badEvent (secret : Nat) :
    Finset (TwistUniformFunctionModel60.UniformSample field) := by
  classical
  exact TwistFiniteReadoutEvent60.scanBad selectedBase derivedTag
    (observedTag secret) secret ∪
      TwistDerivedEvent60.parityBad modelDerive modelTagFunction

/-- The seven source-selected exact-order points, actual projective coordinate
map and concrete field discharge all algebraic premises of the model bound. -/
theorem concrete_model_bad_count_128 (secret : Nat) :
    ((TwistFiniteReadoutEvent60.scanBad selectedBase
        (TwistDerivedEvent60.derivedTag
          (TwistProjectiveModelJoin60.reducedCoordinate
            (178 : F) 2 (fun value : F => value.val))
          (TwistUniformFunctionModel60.uniformDerive field)
          (TwistUniformFunctionModel60.uniformTag field))
        (TwistDerivedEvent60.observed selectedBase
          (TwistProjectiveModelJoin60.reducedCoordinate
            (178 : F) 2 (fun value : F => value.val))
          (TwistUniformFunctionModel60.uniformDerive field)
          (TwistUniformFunctionModel60.uniformTag field) secret) secret) ∪
      TwistDerivedEvent60.parityBad
        (TwistUniformFunctionModel60.uniformDerive field)
        (TwistUniformFunctionModel60.uniformTag field)).card * 2 ^ 128 ≤
          Fintype.card (TwistUniformFunctionModel60.UniformSample field) := by
  obtain ⟨injective, bound, unit, large⟩ := field_encoding_facts
  exact (TwistProjectiveModelJoin60.projective_model_readout_128
    (178 : F) 2 (fun value : F => value.val) injective field secret
    large bound selectedBase unit selected_base_exact).1

theorem concrete_model_readout_128 (secret : Nat) :
    (badEvent secret).card * 2 ^ 128 ≤
      Fintype.card (TwistUniformFunctionModel60.UniformSample field) ∧
    ∀ sample ∉ badEvent secret,
      (TwistReadoutScan60.collect
        (TwistFiniteReadoutEvent60.guessTag selectedBase derivedTag sample)
        (observedTag secret sample) TwistSignedCRT.factors).1 =
          some (TwistReadoutScan60.unsignedRecords secret TwistSignedCRT.factors) ∧
      secret % 37220200115549684379403037 ∈
        SignedCrtRepresentatives.rawRepresentatives
          (TwistReadoutScan60.unsignedRecords secret TwistSignedCRT.factors) ∧
      (SignedCrtRepresentatives.rawRepresentatives
        (TwistReadoutScan60.unsignedRecords secret TwistSignedCRT.factors)).length ≤
          128 ∧
      (TwistReadoutScan60.collect
        (TwistFiniteReadoutEvent60.guessTag selectedBase derivedTag sample)
        (observedTag secret sample) TwistSignedCRT.factors).2 ≤ 1417913 := by
  obtain ⟨injective, bound, unit, large⟩ := field_encoding_facts
  simpa only [badEvent, derivedTag, observedTag, selectedCoordinate,
    modelDerive, modelTagFunction] using
    (TwistProjectiveModelJoin60.projective_model_readout_128
      (178 : F) 2 (fun value : F => value.val) injective field secret
      large bound selectedBase unit selected_base_exact)

end Cryptopals.TwistConcreteModelJoin60
