import SEAKernelConstructionHost
import SEAElkiesCheckedGuards
import SEAVeluValidationWork

set_option autoImplicit false
set_option Elab.async false

/-! The constructor's executed extraction check derives the literal top
one. Its actual return therefore supplies shape, cell sizes, the separate
Vélu helper domain and the complete checked-wrapper budget envelope. -/
namespace Cryptopals.SEAElkiesConstructedKernelMeaning

open SEAKernelConstructionPrograms

theorem checked_top (csharp : Bool) (degree : Nat) (state : SEAKernelExtractionPrograms.State) (answer : List Int)
    (returned : (SEAKernelExtractionChecks.compute csharp degree state).value=some answer) : answer.getD degree 0=1 := by
  unfold SEAKernelExtractionChecks.compute at returned
  dsimp only at returned
  split_ifs at returned with zero monic
  · have actual := Option.some.inj returned
    rw [←actual]
    change (SEACoefficientDirectStructure.values degree state.kernel).getD degree 0=1
    rw [SEACoefficientDirectStructure.values_coefficient degree state.kernel degree (Nat.le_refl _)]
    exact monic
  all_goals cases returned

theorem after_series_top (csharp : Bool) (p degree : Nat) (source : List Int) (series : SEAKernelSeriesCompose.Frame)
    (answer : List Int) (returned : (afterSeries csharp p degree source series).value=some answer) : answer.getD degree 0=1 := by
  exact checked_top csharp degree _ answer returned

theorem returned_top (csharp : Bool) (p ell : Nat) (a b targetA targetB coordinateSum : Int) (answer : List Int)
    (returned : (compute csharp p ell a b targetA targetB coordinateSum).value=some answer) : answer.getD (degree ell) 0=1 := by
  have body := (SEAKernelConstructionCompletion.returned_body csharp p ell a b targetA targetB coordinateSum answer returned).2
  obtain ⟨source,target,_,_,after⟩ := SEAKernelConstructionCompletion.body_witness csharp p ell (degree ell)
    a b targetA targetB coordinateSum answer body
  obtain ⟨series,_,extracted⟩ := SEAKernelConstructionMeaning.after_coefficients_witness csharp p ell (degree ell)
    coordinateSum source target answer after
  exact after_series_top csharp p (degree ell) source series answer extracted

theorem returned_bits (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b targetA targetB coordinateSum : Int)
    (answer : List Int) (returned : (compute csharp p ell a b targetA targetB coordinateSum).value=some answer) :
    SEASeriesReductionWork.Bounded answer p.size := by
  have canonical := (SEAKernelConstructionHost.returned_answer csharp p ell a b targetA targetB coordinateSum answer returned).2
  exact fun value member => SchoofCrtStepWork.canonical_bits value p p.size (canonical value member) (Nat.le_refl _)

theorem returned_shape (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b targetA targetB coordinateSum : Int)
    (answer : List Int) (returned : (compute csharp p ell a b targetA targetB coordinateSum).value=some answer) :
    (SEAElkiesCheckedGuards.shape ell answer).accepted=true := by
  have length := (SEAKernelConstructionHost.returned_answer csharp p ell a b targetA targetB coordinateSum answer returned).1
  have top := returned_top csharp p ell a b targetA targetB coordinateSum answer returned
  apply (SEAElkiesCheckedGuards.shape_accepted_iff ell answer).mpr
  exact ⟨length,by simpa only [length,Nat.add_sub_cancel] using top⟩

theorem returned_velu_domain (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b targetA targetB coordinateSum : Int)
    (answer : List Int) (returned : (compute csharp p ell a b targetA targetB coordinateSum).value=some answer) :
    SEAVeluValidationWork.Accepted p answer := by
  have header := (SEAKernelConstructionCompletion.returned_body csharp p ell a b targetA targetB coordinateSum answer returned).1
  have domain := (SEAKernelHeaderWork.accepted_iff csharp p ell).mp header
  have positive := SEACoefficientIndices.degree_positive ell domain.2.1
  have shape := (SEAElkiesCheckedGuards.shape_accepted_iff ell answer).mp
    (returned_shape csharp p ell a b targetA targetB coordinateSum answer returned)
  have length : answer.length=degree ell+1 := shape.1
  refine ⟨domain.1,by change 0<degree ell at positive; omega,?_⟩
  rw [shape.2]
  exact Int.emod_eq_of_lt (by omega) (by exact_mod_cast (Fact.out : Nat.Prime p).one_lt)

theorem separate_velu_returns (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b targetA targetB coordinateSum : Int)
    (answer : List Int) (returned : (compute csharp p ell a b targetA targetB coordinateSum).value=some answer) :
    ∃ actual,(SEAVeluValidationWork.compute csharp p a b answer).value=some actual :=
  (SEAVeluValidationWork.returns_iff csharp p a b answer).mpr
    (returned_velu_domain csharp p ell a b targetA targetB coordinateSum answer returned)

end Cryptopals.SEAElkiesConstructedKernelMeaning
