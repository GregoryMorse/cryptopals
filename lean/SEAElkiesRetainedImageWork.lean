import SEAElkiesImageInvariants
import SEAElkiesPreparedScanWork

set_option autoImplicit false
set_option Elab.async false

/-! A recursive child already owns its constructor output. Read its
stored values and prepare one image using its retained arithmetic cache;
do not normalize/construct that child a second time. Unit-cache contents
are retained, and every bound holds for any valid incoming runtime. -/
namespace Cryptopals.SEAElkiesRetainedImageWork

open SchoofPointRuntime SchoofCubicCacheWork SchoofPreparedStartContracts
open SchoofPointScheduleBounds SEAElkiesSeedImageWork

abbrev Prepared := SchoofPreparedInitializationWork.Prepared
abbrev Images := SEAElkiesSeedImageWork.Images

variable {p height width : Nat} [Fact (Nat.Prime p)]

def frame (ctx : Context p height width) (prepared : Prepared) (state : Runtime) :
    SchoofBinaryPowerWork.Step Images State :=
  SEAElkiesSeedImageWork.execute ctx.csharp p p ctx.initial ctx.cubic prepared.x
    (SEAElkiesPreparedImageWork.cachedCubic prepared.state) prepared.root state.arithmetic

def execute (ctx : Context p height width) (prepared : Prepared) (state : Runtime) :
    SchoofBinaryPowerWork.Step Images Runtime :=
  let actual := frame ctx prepared state
  ⟨actual.value,⟨actual.state,state.units⟩,actual.cost⟩

def budget (ctx : Context p height width) : Nat := SEAElkiesSeedImageWork.budget ctx.csharp height ctx.initial.length width height

theorem bounded_frame (ctx : Context p height width) (wide : 2≤width) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) :
    PointBounded height width (execute ctx prepared state).value.1 ∧
      PointBounded height width (execute ctx prepared state).value.2 ∧
      BoundedState p height width (execute ctx prepared state).state.arithmetic ∧
      (execute ctx prepared state).cost+statePotential ctx (execute ctx prepared state).state ≤ budget ctx+statePotential ctx state :=
  SEAElkiesSeedImageWork.execute_closed ctx.csharp p p height width height
    (Fact.out : Nat.Prime p).one_lt ctx.within (Nat.size_le.mpr ctx.within)
    ctx.initial ctx.cubic prepared.x (SEAElkiesPreparedImageWork.cachedCubic prepared.state)
    ctx.initialValid ctx.degreeBound wide ctx.cubicBound generated.xBound
    (SEAElkiesPreparedImageWork.cached_cubic_bounded p height width prepared.state generated.valid.1)
    prepared.root generated.rootBound state.arithmetic valid.1

theorem frame_good (ctx : Context p height width) (wide : 2≤width) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) :
    GoodPoint p height width (execute ctx prepared state).value.1 ∧
      GoodPoint p height width (execute ctx prepared state).value.2 := by
  have bounded := bounded_frame ctx wide prepared generated state valid
  have canonical := SEAElkiesFreshImageRuntime.frame_canonical ctx.csharp p p ctx.initial ctx.cubic prepared.x
    (SEAElkiesPreparedImageWork.cachedCubic prepared.state) generated.xReady prepared.root
    (fun raw found host => (generated.rootReady raw found host).1) state.arithmetic
  exact ⟨SEAElkiesPreparedScanWork.point_good p height width _ canonical.1 bounded.1,
    SEAElkiesPreparedScanWork.point_good p height width _ canonical.2 bounded.2.1⟩

theorem runtime_valid (ctx : Context p height width) (wide : 2≤width) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) :
    Valid ctx (execute ctx prepared state).state :=
  ⟨(bounded_frame ctx wide prepared generated state valid).2.2.1,
    SEAElkiesSeedImageWork.execute_correct ctx.csharp p p ctx.initial ctx.cubic prepared.x
      (SEAElkiesPreparedImageWork.cachedCubic prepared.state) ctx.initialValid prepared.root state.arithmetic valid.2.1,
    valid.2.2⟩

omit [Fact (Nat.Prime p)] in
theorem units_unchanged (ctx : Context p height width) (prepared : Prepared) (state : Runtime) :
    (execute ctx prepared state).state.units=state.units := rfl

theorem reduced_frame (ctx : Context p height width) (prepared : Prepared)
    (generated : Generated ctx prepared) (state : Runtime) (valid : Valid ctx state) :
    SchoofReducedTraceOperands.ReducedPoint p ctx.initial.length (execute ctx prepared state).value.1 ∧
      SchoofReducedTraceOperands.ReducedPoint p ctx.initial.length (execute ctx prepared state).value.2 :=
  SEAElkiesImageInvariants.frame_reduced ctx p (Fact.out : Nat.Prime p).pos prepared generated
    (SEAElkiesPreparedImageWork.cachedCubic prepared.state) state.arithmetic valid.2.1

theorem signed_frame (ctx : Context p height width) (prepared : Prepared)
    (raw : List Int) (signed : prepared.root=some raw) (state : Runtime) (valid : Valid ctx state) :
    SchoofSignedTraceOperands.ConstantPoint (execute ctx prepared state).value.1 ∧
      SchoofSignedTraceOperands.ConstantPoint (execute ctx prepared state).value.2 := by
  unfold execute frame
  rw [signed]
  exact SEAElkiesImageInvariants.frame_constant ctx p prepared.x
    (SEAElkiesPreparedImageWork.cachedCubic prepared.state) raw state.arithmetic valid.2.1

end Cryptopals.SEAElkiesRetainedImageWork
