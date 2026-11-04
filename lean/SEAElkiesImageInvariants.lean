import SEAElkiesFreshImageRuntime
import SchoofReducedTraceOperands
import SchoofSignedTraceOperands

set_option autoImplicit false
set_option Elab.async false

/-! The retained seed/one-image program produces component-degree reduced
coordinates. A signed component also produces constant pairs. These
stronger invariants justify the actual split payload, beyond global width
bounds, and do not reconstruct an already created child component. -/
namespace Cryptopals.SEAElkiesImageInvariants

open SchoofPointRuntime SchoofPreparedStartContracts SchoofCubicCacheWork
open SchoofReducedTraceOperands SchoofSignedTraceOperands

abbrev Point := SEAElkiesSeedImageWork.Point

variable {p height width : Nat} [Fact (Nat.Prime p)]

theorem seed_reduced (ctx : Context p height width) (prepared : SchoofPreparedInitializationWork.Prepared)
    (generated : Generated ctx prepared) (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    ReducedPoint p ctx.initial.length (SEAElkiesSeedImageWork.seed ctx.csharp p ctx.initial prepared.x prepared.root state).value := by
  let first := SchoofFrobeniusWork.xRead ctx.csharp p ctx.initial prepared.x state
  have xManual := SchoofFrobeniusWork.x_read_manual ctx.csharp p ctx.initial ctx.cubic prepared.x
    ctx.initialValid generated.xCorrect state correct
  have xReduced : ReducedArray p ctx.initial.length first.value := by
    change ReducedArray p ctx.initial.length (SchoofFrobeniusWork.xRead ctx.csharp p ctx.initial prepared.x state).value
    rw [xManual]
    exact reduction_reduced ctx.initial [0,1]
  have canonical := SEAElkiesOrdinateRead.execute_canonical ctx.csharp p ctx.initial prepared.root
    (fun raw found host => (generated.rootReady raw found host).1) first.state
  have sizes := SEAElkiesOrdinateRead.execute_length ctx.csharp p ctx.initial ctx.positive prepared.root
    (fun raw found host => (generated.rootReady raw found host).2) first.state
  have zero := zero_reduced (p := p) ctx.initial.length
  exact ⟨⟨xReduced,zero.2⟩,⟨⟨canonical.1,sizes.1⟩,⟨canonical.2,sizes.2⟩⟩,one_reduced _ ctx.positive⟩

theorem image_reduced (ctx : Context p height width) (field : Nat) (positive : 0<field)
    (storedX storedF : List Int) (root : Option (List Int)) (state : State) :
    ReducedPoint p ctx.initial.length
      (SEAElkiesSeedImageWork.image ctx.csharp p field ctx.initial ctx.cubic storedX storedF root state).value := by
  have canonical := SEAElkiesSeedImageWork.image_canonical ctx.csharp p field ctx.initial ctx.cubic storedX storedF root state
  have zero := zero_reduced (p := p) ctx.initial.length
  have one := one_reduced (p := p) ctx.initial.length ctx.positive
  cases host : ctx.csharp with
  | false =>
      let t := SEAElkiesPythonImageWork.trace p field ctx.initial storedX storedF root state
      have xp := SchoofPreparationPrimitivesWork.power_length false p ctx.initial storedX field ctx.positive state
      have yp := SchoofProjectionWork.execute_length false p ctx.initial root ([],t.half.value) t.half.state
      rw [host] at canonical
      exact ⟨⟨⟨canonical.1.1,xp⟩,zero.2⟩,⟨⟨canonical.2.1.1,yp.1⟩,⟨canonical.2.1.2,yp.2⟩⟩,one⟩
  | true =>
      let t := SEAElkiesCSharpImageWork.trace p field ctx.initial ctx.cubic root state
      have xp := SchoofPairPowerWork.value_length_positive true p ctx.initial ctx.cubic field positive (t.x.value,[]) t.x.state
      have yp := SchoofPairPowerWork.value_length_positive true p ctx.initial ctx.cubic field positive t.y.value t.y.state
      rw [host] at canonical
      exact ⟨⟨⟨canonical.1.1,xp.1⟩,⟨canonical.1.2,xp.2⟩⟩,
        ⟨⟨canonical.2.1.1,yp.1⟩,⟨canonical.2.1.2,yp.2⟩⟩,one⟩

theorem frame_reduced (ctx : Context p height width) (field : Nat) (positive : 0<field)
    (prepared : SchoofPreparedInitializationWork.Prepared) (generated : Generated ctx prepared)
    (storedF : List Int) (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    let actual := SEAElkiesSeedImageWork.execute ctx.csharp p field ctx.initial ctx.cubic prepared.x storedF prepared.root state
    ReducedPoint p ctx.initial.length actual.value.1 ∧ ReducedPoint p ctx.initial.length actual.value.2 :=
  ⟨seed_reduced ctx prepared generated state correct,image_reduced ctx field positive prepared.x storedF prepared.root _⟩

theorem pair_power_constant (ctx : Context p height width) (exponent : Nat)
    (value : SchoofPairProductWork.Value) (constant : Constant value) (state : State)
    (correct : Correct p ctx.initial ctx.cubic state) :
    Constant (SchoofPairPowerWork.power ctx.csharp p ctx.initial ctx.cubic exponent value state).value := by
  rw [SchoofPairPowerWork.erases ctx.csharp p ctx.initial ctx.cubic ctx.initialValid exponent value state correct]
  exact SchoofSourceBinaryPower.loop_valid (SchoofPairProductWork.manual p ctx.initial ctx.cubic)
    Constant (product_constant ctx) exponent SchoofPairPowerWork.one value rfl constant

omit [Fact (Nat.Prime p)] in
theorem ordinate_constant (ctx : Context p height width) (raw : List Int) (state : State) :
    Constant (SEAElkiesOrdinateRead.execute ctx.csharp p ctx.initial (some raw) state).value := by
  cases ctx.csharp <;> rfl

omit [Fact (Nat.Prime p)] in
theorem seed_constant (ctx : Context p height width) (storedX raw : List Int) (state : State) :
    ConstantPoint (SEAElkiesSeedImageWork.seed ctx.csharp p ctx.initial storedX (some raw) state).value :=
  ⟨rfl,ordinate_constant ctx raw _,rfl⟩

theorem image_constant (ctx : Context p height width) (field : Nat) (storedX storedF raw : List Int)
    (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    ConstantPoint (SEAElkiesSeedImageWork.image ctx.csharp p field ctx.initial ctx.cubic storedX storedF (some raw) state).value := by
  cases host : ctx.csharp with
  | false => exact ⟨rfl,rfl,rfl⟩
  | true =>
      let t := SEAElkiesCSharpImageWork.trace p field ctx.initial ctx.cubic (some raw) state
      have cx := SchoofFrobeniusWork.x_read_correct true p ctx.initial ctx.cubic [] state correct
      have cxp := SchoofPairPowerWork.state_correct true p ctx.initial ctx.cubic ctx.initialValid field (t.x.value,[]) t.x.state cx
      have cy := SEAElkiesOrdinateRead.execute_correct true p ctx.initial ctx.cubic (some raw) t.xP.state cxp
      have xp := pair_power_constant ctx field (t.x.value,[]) rfl t.x.state cx
      have yc : Constant t.y.value := rfl
      have yp := pair_power_constant ctx field t.y.value yc t.y.state cy
      rw [host] at xp yp
      exact ⟨xp,yp,rfl⟩

theorem frame_constant (ctx : Context p height width) (field : Nat) (storedX storedF raw : List Int)
    (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    let actual := SEAElkiesSeedImageWork.execute ctx.csharp p field ctx.initial ctx.cubic storedX storedF (some raw) state
    ConstantPoint actual.value.1 ∧ ConstantPoint actual.value.2 :=
  ⟨seed_constant ctx storedX raw state,image_constant ctx field storedX storedF raw _
    (SEAElkiesSeedImageWork.seed_correct ctx.csharp p ctx.initial ctx.cubic storedX (some raw) state correct)⟩

end Cryptopals.SEAElkiesImageInvariants
