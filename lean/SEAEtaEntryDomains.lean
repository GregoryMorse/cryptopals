import SEAEtaEntryData
import SEASeriesDenominatorValidation
import SEAEtaNewtonCoreResults

set_option autoImplicit false

/-! Eager denominator validation derives the exact composite-ring units
used by Newton recovery. Native representability is an original-input
domain, separate from mathematical correctness over unbounded integers.
C#'s division guard does not require its stopping square to fit a word. -/
namespace Cryptopals.SEAEtaEntryDomains

open SEAEtaEntryChecks SEASeriesReductionWork SEAEtaNewtonCoreResults

theorem denominator_accepted_iff (context : Context) (ell : Nat) :
    (SEASeriesDenominatorValidation.validate context (ell+1)).failure=none ↔ Admissible context ell := by
  rw [SEASeriesDenominatorValidation.validation_accepted_iff]
  constructor
  · intro valid p mode j positive within
    have allowed := valid j positive within
    simpa only [SEASeriesDivisionWork.ValidDenominator,mode] using allowed
  · intro admissible j positive within
    cases mode : context.modulus with
    | none => simp only [SEASeriesDivisionWork.ValidDenominator,mode]
    | some p => simpa only [SEASeriesDivisionWork.ValidDenominator,mode] using admissible p mode j positive within

theorem denominator_complete_cost (context : Context) (ell : Nat) :
    (SEASeriesDenominatorValidation.validate context (ell+1)).work ≤
      SEASeriesDenominatorValidation.budget context (ell+1) (ell+1).size :=
  SEASeriesDenominatorValidation.validation_complete_cost context (ell+1)

theorem rejected_denominator (context : Context) (ell bad : Nat)
    (failed : (SEASeriesDenominatorValidation.validate context (ell+1)).failure=some bad) :
    0 < bad ∧ bad ≤ ell+1 ∧ ¬SEASeriesDivisionWork.ValidDenominator context bad :=
  SEASeriesDenominatorValidation.validation_failed_range context (ell+1) bad failed

theorem integer_denominators (context : Context) (ell : Nat) (mode : context.modulus=none) :
    (SEASeriesDenominatorValidation.validate context (ell+1)).failure=none :=
  SEASeriesDenominatorValidation.integer_validation context (ell+1) mode

theorem checked_terms (ell verification : Nat) :
    SEAEtaParameterBounds.precision ell verification-SEAEtaParameters.sourceV ell-1=verification+1 := by
  dsimp only [SEAEtaParameterBounds.precision]
  omega

structure NativeDomain (limit : Nat) (input : Input) : Prop where
  room : 288 ≤ limit
  levelWord : -((limit : Int)+1) ≤ input.level ∧ input.level ≤ (limit : Int)
  verificationWord : -((limit : Int)+1) ≤ input.verification ∧ input.verification ≤ (limit : Int)
  allocation : Valid input → SEAEtaParameterBounds.expanded input.level.toNat input.verification.toNat ≤ limit

theorem returned_allocation (csharp : Bool) (limit : Nat) (input : Input) (ready : SEAEtaEntryData.Ready)
    (domain : NativeDomain limit input) (returned : (SEAEtaEntryData.compute csharp input).ready=some ready) :
    3 ≤ ready.ell ∧ 288 ≤ limit ∧ SEAEtaParameterBounds.expanded ready.ell ready.verification ≤ limit := by
  have valid := SEAEtaEntryData.returned_valid csharp input ready returned
  have fields := SEAEtaEntryData.returned_fields csharp input ready returned
  have ranges := SEAEtaEntryData.returned_domain csharp input ready returned
  refine ⟨ranges.1,domain.room,?_⟩
  rw [fields.2.2.1,fields.2.2.2.1]
  exact domain.allocation valid

theorem native_parameters (ell verification limit : Nat) (three : 3 ≤ ell)
    (room : 288 ≤ limit) (allocated : SEAEtaParameterBounds.expanded ell verification ≤ limit) :
    SEAEtaParameters.sourceS ell ≤ limit ∧ SEAEtaParameters.sourceV ell ≤ limit ∧
      SEAEtaParameterBounds.precision ell verification ≤ limit ∧ verification ≤ limit ∧
      ell+2 ≤ limit ∧ 2*SEAEtaParameters.sourceS ell ≤ limit ∧
      3*SEAEtaParameterBounds.precision ell verification ≤ limit := by
  have temporary := SEAEtaParameterBounds.native_temporaries ell verification 0 limit three (by omega) room allocated
  have scale := SEAEtaParameters.source_s_le_twelve ell
  have precision := SEAEtaParameterBounds.prefix_inside ell verification (by omega)
  have covers := SEAEtaParameterBounds.precision_covers ell verification
  have exact : SEAEtaParameterBounds.precision ell verification=SEAEtaParameters.sourceV ell+2+verification := rfl
  omega

theorem native_search_prefix (ell verification candidate limit : Nat) (three : 3 ≤ ell)
    (room : 288 ≤ limit) (allocated : SEAEtaParameterBounds.expanded ell verification ≤ limit)
    (reached : candidate ≤ SEAEtaParameters.sourceS ell) : candidate*(ell-1) ≤ limit := by
  have temporary := (SEAEtaParameterBounds.native_temporaries ell verification 0 limit three (by omega) room allocated).1
  exact (Nat.mul_le_mul_right (ell-1) reached).trans temporary

theorem native_stage (ell verification stage limit : Nat) (three : 3 ≤ ell)
    (room : 288 ≤ limit) (allocated : SEAEtaParameterBounds.expanded ell verification ≤ limit)
    (reached : stage ≤ ell+1) :
    stage*SEAEtaParameters.sourceV ell ≤ limit ∧ SEAEtaParameters.sourceS ell*stage ≤ limit ∧
      SEAEtaParameterBounds.weight ell stage+1 ≤ limit := by
  have temporary := SEAEtaParameterBounds.native_temporaries ell verification stage limit three reached room allocated
  have weight := SEAEtaParameterBounds.weight_inside ell verification stage (by omega) reached
  have precision := (native_parameters ell verification limit three room allocated).2.2.1
  exact ⟨temporary.2.1,temporary.2.2.1,by omega⟩

theorem native_trial_iteration (csharp : Bool) (n d limit : Nat) (two : 2 ≤ d)
    (inside : d ≤ n) (represented : n ≤ limit) :
    d ≤ limit ∧ n/d ≤ limit ∧ (SEAEtaLevelTrial.active csharp n d → d+1 ≤ limit) := by
  refine ⟨inside.trans represented,(Nat.div_le_self n d).trans represented,?_⟩
  intro entered
  have strict := SEAEtaLevelTrial.active_strict csharp n d two entered
  omega

theorem native_metadata (ell verification limit : Nat) (three : 3 ≤ ell)
    (room : 288 ≤ limit) (allocated : SEAEtaParameterBounds.expanded ell verification ≤ limit) :
    0 < SEAEtaParameterBounds.precision ell verification-SEAEtaParameters.sourceV ell-1 ∧
      SEAEtaParameterBounds.precision ell verification-SEAEtaParameters.sourceV ell-1 ≤ limit := by
  rw [checked_terms]
  have bounded := native_parameters ell verification limit three room allocated
  have exact : SEAEtaParameterBounds.precision ell verification=SEAEtaParameters.sourceV ell+2+verification := rfl
  omega

end Cryptopals.SEAEtaEntryDomains
