import CurveCanonicalSeaPrices

set_option autoImplicit false
set_option Elab.async false

/-! Original-input representability domains used by the mathematical
entries and selected generator. These certify the listed arithmetic
counters/parameters, separately from physical allocator or runtime claims.
Signed negative matching budgets remain rejected by actual admission. -/
namespace Cryptopals.CurveOriginalFiniteDomains

theorem classical_supported (host elementary oddOnly : Bool) (p : Nat) (a b : Int)
    (bits : host=true → p.size ≤ 33550335) :
    SchoofOriginalGeneratedEntry.Supported (CurveOriginalSignedInputs.input host elementary oddOnly p a b) := bits

theorem sea_supported (host : Bool) (p : Nat) (raw : Option Int) (bits : host=true → p.size ≤ 46340)
    (explicit : host=true → ∀ value, raw=some value → value ≤ 2147483647) :
    CurveCounterEntryDomains.Supported host p raw := by
  intro selected
  exact ⟨by have := bits selected; omega, fun _ => bits selected, explicit selected⟩

theorem default_supported (host : Bool) (p : Nat) (bits : host=true → p.size ≤ 46340) :
    CurveCounterEntryDomains.Supported host p none :=
  sea_supported host p none bits (fun _ _ impossible => by cases impossible)

theorem entry_bounds (host : Bool) (p : Nat) (raw : Option Int)
    (supported : CurveCounterEntryDomains.Supported host p raw) (selected : host=true) :
    4*SchoofOddSelectorPublic.curveCutoff p ≤ 2147483647 ∧ p.size ≤ 2147483647 ∧
      (p.size+1)/2 ≤ 2147483647 ∧ SEAObservationEntryWork.matchingValue p raw ≤ 2147483647 := by
  have field := CurveCounterEntryDomains.selector_and_root_fit p (supported selected).1
  exact ⟨field.1,field.2.1,field.2.2,CurveCounterEntryDomains.matching_value_fits p raw
    (supported selected).2.1 (supported selected).2.2⟩

variable {p : Nat} [Fact (Nat.Prime p)]

omit [Fact (Nat.Prime p)] in
theorem accepted_matching_bounds (input : SEAOriginalGeneratedEntry.Input) (raw : Option Int) (rounds cap : Nat)
    (tables : SEAEntryPrimalityWork.Tables) (supported : CurveCounterEntryDomains.Supported input.csharp p raw)
    (accepted : (SEAObservationEntryWork.compute input.csharp p input.a input.b raw rounds cap tables).accepted=true)
    (host : input.csharp=true) :
    0 ≤ SEAObservationEntryWork.matchingValue p raw ∧ SEAObservationEntryWork.matchingValue p raw ≤ 2147483647 :=
  SEAOriginalGeneratedEntry.accepted_matching_domain input raw rounds cap tables accepted supported host

theorem selected_generator_domain (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config) (bits : p.size ≤ 384) (terms : config.verification ≤ 512)
    (host : config.csharp=true) :
    SEAEtaEntryDomains.NativeDomain 2147483647 (SEAElkiesRelationInput.input p step.ell config.integerRelation config.verification config.route) :=
  CurveAuxiliarySharpGenerated.generator_native config step member
    (fun _ => CurveAuxiliarySharpProduct.allocation_supported p config.verification bits terms) host

theorem selected_generator_temporaries (config : SEAObservationStepContext.Configuration p) (step : SchoofPrimeResidue.Auxiliary p)
    (member : step ∈ SEAControllerGeneratedEntry.selected config) (bits : p.size ≤ 384) (terms : config.verification ≤ 512)
    (stage : Nat) (reached : stage ≤ step.ell+1) :
    SEAEtaParameters.sourceS step.ell*(step.ell-1) ≤ 2147483647 ∧
      stage*SEAEtaParameters.sourceV step.ell ≤ 2147483647 ∧ SEAEtaParameters.sourceS step.ell*stage ≤ 2147483647 ∧
      step.ell+2 ≤ 2147483647 ∧ 3*SEAEtaParameterBounds.precision step.ell config.verification ≤ 2147483647 := by
  have allocated := CurveAuxiliarySharpProduct.allocation_supported p config.verification bits terms
  have room := CurveAuxiliarySharpSelectors.room p config.verification allocated
  have level := CurveAuxiliarySharpGenerated.sea_bound config (fun _ => room) step member
  have three := CurveGeneratorGeneratedJoin.auxiliary_three step
  have expanded := CurveGeneratorLayoutBounds.expanded_bound step.ell (CurveAuxiliarySharpProduct.bound p) config.verification (by omega) level
  have native := CurveAuxiliarySharpProduct.native_precision p config.verification allocated
  exact CurveGeneratorNativeInputs.parameter_temporaries step.ell config.verification stage 2147483647 three reached (by decide) (expanded.trans native)

end Cryptopals.CurveOriginalFiniteDomains
