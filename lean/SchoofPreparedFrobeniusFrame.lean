import SchoofPointTraceWork
import SchoofConstructedFrobeniusWork

set_option autoImplicit false

/-! Derive canonical Frobenius images and the complete signed-entry frame.
The report keeps the actual arithmetic state and existing certified units.
Rejected fields retain their exact prefix; accepted images are generated,
not supplied as a successful preparation premise. -/
namespace Cryptopals.SchoofPreparedFrobeniusFrame

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPreparationPrimitivesWork
open SchoofPointRuntime SchoofPointSchedules SchoofPointScheduleBounds
open SchoofUnitCacheLookupWork SchoofPointBranchRules SchoofReachedWork

abbrev Value := SchoofPairProductWork.Value
abbrev Images := SchoofFrobeniusWork.Images

variable {p height width : Nat} [Fact (Nat.Prime p)]

def ImagesGood (p height width : Nat) (images : Images) : Prop :=
  GoodPoint p height width images.1 ∧ GoodPoint p height width images.2

def OptionGood (p height width : Nat) (images : Option Images) : Prop :=
  ∀ value, images=some value → ImagesGood p height width value

theorem images_normalized (ctx : Context p height width) (field : Nat) (storedX : List Int)
    (root : Option (List Int)) (state : State) :
    let images := (SchoofFrobeniusWork.execute ctx.csharp p field ctx.initial ctx.cubic storedX root state).value
    (SchoofPairPowerWork.CanonicalValue p images.1.x ∧ SchoofPairPowerWork.CanonicalValue p images.1.y ∧
      SchoofPairPowerWork.CanonicalValue p images.1.z) ∧
    (SchoofPairPowerWork.CanonicalValue p images.2.x ∧ SchoofPairPowerWork.CanonicalValue p images.2.y ∧
      SchoofPairPowerWork.CanonicalValue p images.2.z) := by
  let t := SchoofFrobeniusWork.trace ctx.csharp p field ctx.initial ctx.cubic storedX root state
  have first := power_canonical ctx.csharp p ctx.initial t.x.value field t.x.state
  have second := power_canonical ctx.csharp p ctx.initial t.xP.value field t.xP.state
  have yFirst := SchoofProjectionWork.execute_canonical ctx.csharp p (Fact.out : Nat.Prime p).pos ctx.initial root ([],t.half.value) t.second.state
  have ySecond := SchoofProjectionWork.execute_canonical ctx.csharp p (Fact.out : Nat.Prime p).pos ctx.initial root ([],t.second.value) t.yP.state
  have zero := zero_good p height width
  have one := one_good ctx
  exact ⟨⟨⟨first,zero.1.1⟩,yFirst,one.1⟩,⟨⟨second,zero.1.1⟩,ySecond,one.1⟩⟩

theorem images_good (ctx : Context p height width) (wide : 2≤width) (field exponentBits : Nat)
    (fieldBound : field.size≤exponentBits) (storedX : List Int) (storedBound : Bounded height width storedX)
    (root : Option (List Int)) (rootBound : ∀ raw, root=some raw → Bounded height width raw)
    (state : State) (bounded : BoundedState p height width state) :
    ImagesGood p height width (SchoofFrobeniusWork.execute ctx.csharp p field ctx.initial ctx.cubic storedX root state).value := by
  have shape := SchoofFrobeniusWork.images_bounded ctx.csharp p field height width exponentBits
    (Fact.out : Nat.Prime p).one_lt ctx.within fieldBound ctx.initial ctx.cubic storedX ctx.initialValid
    ctx.degreeBound wide ctx.cubicBound storedBound root rootBound state bounded
  have canonical := images_normalized ctx field storedX root state
  exact ⟨⟨⟨canonical.1.1,shape.1.1⟩,⟨canonical.1.2.1,shape.1.2.1⟩,canonical.1.2.2,shape.1.2.2⟩,
    ⟨⟨canonical.2.1,shape.2.1⟩,⟨canonical.2.2.1,shape.2.2.1⟩,canonical.2.2.2,shape.2.2.2⟩⟩

def signedReference (ctx : Context p height width) (field : Int) (root : Option (List Int)) : Option Images :=
  if 0≤field ∧ field%2=1 then some (SchoofFrobeniusWorkMeaning.manual p field.toNat ctx.initial ctx.cubic root) else none

theorem signed_reference (ctx : Context p height width) (field : Int) (storedX : List Int)
    (storedCorrect : ctx.csharp=false → storedX=SchoofCubicCacheWork.manual p ctx.initial [0,1])
    (root : Option (List Int))
    (ready : ∀ raw, root=some raw → ctx.csharp=false → normalizeFieldArray p raw=raw ∧ raw.length≤ctx.initial.length)
    (state : State) (correct : Correct p ctx.initial ctx.cubic state) :
    (SchoofSignedFrobeniusEntryWork.execute ctx.csharp p field ctx.initial ctx.cubic storedX root state).value=
      signedReference ctx field root := by
  by_cases accepted : 0≤field ∧ field%2=1
  · rw [SchoofSignedFrobeniusEntryWork.accepted_exact ctx.csharp p field accepted.1 accepted.2]
    change some (SchoofFrobeniusWork.execute ctx.csharp p field.toNat ctx.initial ctx.cubic storedX root state).value=_
    rw [SchoofFrobeniusWorkMeaning.execute_manual ctx.csharp p field.toNat ctx.initial ctx.cubic storedX ctx.initialValid storedCorrect root ready state correct]
    simp only [signedReference,ite_eq_left accepted]
  · have rejected : (SchoofSignedFrobeniusEntryWork.execute ctx.csharp p field ctx.initial ctx.cubic storedX root state).value=none := by
      cases found : (SchoofSignedFrobeniusEntryWork.execute ctx.csharp p field ctx.initial ctx.cubic storedX root state).value with
      | none => rfl
      | some images =>
          have existsImages : (SchoofSignedFrobeniusEntryWork.execute ctx.csharp p field ctx.initial ctx.cubic storedX root state).value.isSome=true := by rw [found]; rfl
          exact False.elim (accepted ((SchoofSignedFrobeniusEntryWork.accepted_iff ctx.csharp p field ctx.initial ctx.cubic storedX root state).mp existsImages))
    simpa only [signedReference,ite_eq_right accepted] using rejected

theorem signed_frame (ctx : Context p height width) (wide : 2≤width) (field : Int) (exponentBits : Nat)
    (fieldBound : field.natAbs.size≤exponentBits) (storedX : List Int) (storedBound : Bounded height width storedX)
    (root : Option (List Int)) (rootBound : ∀ raw, root=some raw → Bounded height width raw)
    (state : State) (bounded : BoundedState p height width state) (correct : Correct p ctx.initial ctx.cubic state) :
    let actual := SchoofSignedFrobeniusEntryWork.execute ctx.csharp p field ctx.initial ctx.cubic storedX root state
    BoundedState p height width actual.state ∧ Correct p ctx.initial ctx.cubic actual.state ∧
      OptionGood p height width actual.value := by
  have sound := SchoofSignedFrobeniusEntryWork.state_correct ctx.csharp p field ctx.initial ctx.cubic storedX ctx.initialValid root state correct
  by_cases rejected : (SchoofSignedFrobeniusEntryWork.execute ctx.csharp p field ctx.initial ctx.cubic storedX root state).value=none
  · have same := SchoofSignedFrobeniusEntryWork.rejected_state ctx.csharp p field ctx.initial ctx.cubic storedX root state rejected
    refine ⟨by rw [same]; exact bounded,sound,?_⟩
    intro images returned
    rw [rejected] at returned
    cases returned
  · have existsImages : (SchoofSignedFrobeniusEntryWork.execute ctx.csharp p field ctx.initial ctx.cubic storedX root state).value.isSome=true := by
      cases found : (SchoofSignedFrobeniusEntryWork.execute ctx.csharp p field ctx.initial ctx.cubic storedX root state).value with
      | none => exact False.elim (rejected found)
      | some images => rfl
    have accepted := (SchoofSignedFrobeniusEntryWork.accepted_iff ctx.csharp p field ctx.initial ctx.cubic storedX root state).mp existsImages
    rw [SchoofSignedFrobeniusEntryWork.accepted_exact ctx.csharp p field accepted.1 accepted.2]
    have bits := SchoofSignedFrobeniusEntryWork.natural_bits field exponentBits accepted.1 fieldBound
    refine ⟨SchoofFrobeniusWork.state_bounded ctx.csharp p field.toNat height width exponentBits
      (Fact.out : Nat.Prime p).one_lt ctx.within bits ctx.initial ctx.cubic storedX ctx.initialValid ctx.degreeBound
      wide ctx.cubicBound storedBound root rootBound state bounded,?_,?_⟩
    · exact SchoofFrobeniusWork.state_correct ctx.csharp p field.toNat ctx.initial ctx.cubic storedX ctx.initialValid root state correct
    · intro images returned
      cases returned
      exact images_good ctx wide field.toNat exponentBits bits storedX storedBound root rootBound state bounded

def run (ctx : Context p height width) (field : Int) (storedX : List Int) (root : Option (List Int)) :
    Run Runtime Value (Option Images) := fun state =>
  let actual := SchoofSignedFrobeniusEntryWork.execute ctx.csharp p field ctx.initial ctx.cubic storedX root state.arithmetic
  ⟨.ok actual.value,⟨actual.state,state.units⟩,actual.cost⟩

theorem run_checked (ctx : Context p height width) (wide : 2≤width) (field : Int) (exponentBits : Nat)
    (fieldBound : field.natAbs.size≤exponentBits) (storedX : List Int) (storedBound : Bounded height width storedX)
    (storedCorrect : ctx.csharp=false → storedX=SchoofCubicCacheWork.manual p ctx.initial [0,1])
    (root : Option (List Int)) (rootBound : ∀ raw, root=some raw → Bounded height width raw)
    (ready : ∀ raw, root=some raw → ctx.csharp=false → normalizeFieldArray p raw=raw ∧ raw.length≤ctx.initial.length) :
    Checked ctx 0 (SchoofSignedFrobeniusEntryWork.budget height ctx.initial.length width exponentBits)
      (run ctx field storedX root) (.ok (signedReference ctx field root)) (OptionGood p height width) := by
  intro state valid
  have frame := signed_frame ctx wide field exponentBits fieldBound storedX storedBound root rootBound state.arithmetic valid.1 valid.2.1
  have value := signed_reference ctx field storedX storedCorrect root ready state.arithmetic valid.2.1
  have work := SchoofSignedFrobeniusEntryWork.cost_potential ctx.csharp p height width exponentBits
    (Fact.out : Nat.Prime p).one_lt ctx.within field fieldBound ctx.initial ctx.cubic storedX ctx.initialValid
    ctx.degreeBound wide ctx.cubicBound storedBound root rootBound state.arithmetic valid.1
  refine ⟨congrArg Except.ok value,⟨frame.1,frame.2.1,valid.2.2⟩,by simp [run,entries],?_,?_⟩
  · intro images returned
    cases returned
    exact frame.2.2
  · simpa only [run,statePotential,Nat.zero_mul,Nat.add_zero] using work

end Cryptopals.SchoofPreparedFrobeniusFrame
