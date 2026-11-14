import CurveGeneratorOriginalBounds

set_option autoImplicit false
set_option Elab.async false

/-! Nonvacuous native domains for the original generator input level.
The global padded prime cutoff is an arithmetic-price envelope, not a
claim that its square fits a 32-bit allocation. Tighter whole-controller
allocation reconciliation belongs to the following parameter rounds. -/
namespace Cryptopals.CurveGeneratorNativeInputs

open SEAEtaNewtonLayout

theorem original_domain (p ell verification limit : Nat) (integerRelation : Bool) (route : Route)
    (three : 3 ≤ ell) (room : 288 ≤ limit) (allocated : SEAEtaParameterBounds.expanded ell verification ≤ limit) :
    SEAEtaEntryDomains.NativeDomain limit (SEAElkiesRelationInput.input p ell integerRelation verification route) := by
  have parameters := SEAEtaEntryDomains.native_parameters ell verification limit three room allocated
  have levelBound := parameters.2.2.2.2.1
  have verificationBound := parameters.2.2.2.1
  refine ⟨room,?_,?_,?_⟩
  · change -((limit : Int)+1) ≤ (ell : Int) ∧ (ell : Int) ≤ limit
    omega
  · change -((limit : Int)+1) ≤ (verification : Int) ∧ (verification : Int) ≤ limit
    omega
  · intro _
    simpa only [SEAElkiesRelationInput.input,Int.toNat_natCast] using allocated

theorem parameter_temporaries (ell verification stage limit : Nat) (three : 3 ≤ ell) (reached : stage ≤ ell+1)
    (room : 288 ≤ limit) (allocated : SEAEtaParameterBounds.expanded ell verification ≤ limit) :
    SEAEtaParameters.sourceS ell*(ell-1) ≤ limit ∧ stage*SEAEtaParameters.sourceV ell ≤ limit ∧
      SEAEtaParameters.sourceS ell*stage ≤ limit ∧ ell+2 ≤ limit ∧ 3*SEAEtaParameterBounds.precision ell verification ≤ limit :=
  SEAEtaParameterBounds.native_temporaries ell verification stage limit three reached room allocated

theorem level_three_allocation (verification : Nat) :
    SEAEtaParameterBounds.expanded 3 verification = 3*(verification+3) := by
  have pole : SEAEtaParameters.sourceV 3 = 1 := by
    have scale := SEAEtaParameters.source_s_minimal 3 6 (by decide) (by decide)
    have identity := SEAEtaParameters.source_v_pole_identity 3
    have positive := SEAEtaParameterBounds.v_positive 3 (by decide)
    norm_num at identity
    omega
  unfold SEAEtaParameterBounds.expanded SEAEtaParameterBounds.precision
  rw [pole]
  omega


end Cryptopals.CurveGeneratorNativeInputs
