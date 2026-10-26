import SchoofPreparedPointReads
import SchoofPreparedFrobeniusFrame

set_option autoImplicit false

/-! Construct the actual point context and derive every initialization
contract. The eager root guard may reject; boundedness/correctness and
stored-value invariants do not assume that it accepted. -/
namespace Cryptopals.SchoofPreparedStartContracts

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPreparationPrimitivesWork
open SchoofPointRuntime SchoofPointSchedules SchoofPointScheduleBounds
open SchoofUnitCacheLookupWork SchoofPointBranchRules

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def context (csharp : Bool) (within : p<2^height) (original cubic : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (positive : 0<original.length)
    (originalBound : Bounded height width (original++[lead])) (cubicBound : Bounded height width cubic) :
    Context p height width where
  csharp := csharp
  initial := SchoofModulusConstructionWork.low p original lead nonzero
  cubic := cubic
  initialValid := SchoofModulusConstructionWork.low_canonical p original lead nonzero
  positive := by rw [SchoofModulusConstructionWork.low_length]; exact positive
  degreeBound := by
    rw [SchoofModulusConstructionWork.low_length]
    have count := originalBound.1
    simp only [List.length_append,List.length_singleton] at count
    omega
  within := within
  cubicBound := cubicBound

theorem context_encoding (csharp : Bool) (within : p<2^height) (original cubic : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (positive : 0<original.length)
    (originalBound : Bounded height width (original++[lead])) (cubicBound : Bounded height width cubic) :
    (context csharp within original cubic lead nonzero positive originalBound cubicBound).initial++[1]=
      SchoofModulusConstructionWork.output csharp p original lead nonzero :=
  (SchoofModulusConstructionWork.output_encoding csharp p original lead nonzero).symm

structure Generated (ctx : Context p height width) (prepared : SchoofPreparedInitializationWork.Prepared) : Prop where
  xBound : Bounded height width prepared.x
  xCorrect : ctx.csharp=false → prepared.x=SchoofCubicCacheWork.manual p ctx.initial [0,1]
  xReady : ctx.csharp=false → normalizeFieldArray p prepared.x=prepared.x
  rootBound : ∀ raw, prepared.root=some raw → Bounded height width raw
  rootReady : ∀ raw, prepared.root=some raw → ctx.csharp=false →
    normalizeFieldArray p raw=raw ∧ raw.length≤ctx.initial.length
  valid : Valid ctx ⟨prepared.state,[]⟩

def initializeValues (ctx : Context p height width) (a : Int) (root : Option (List Int)) :
    SchoofPreparedInitializationWork.Prepared :=
  SchoofPreparedInitializationWork.execute ctx.csharp p ctx.initial ctx.cubic a root

theorem initialization_contracts (ctx : Context p height width) (wide : 2≤width)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw) :
    Generated ctx (initializeValues ctx a root) := by
  have actual := SchoofPreparedInitializationWork.execute_closed ctx.csharp p height width
    (Fact.out : Nat.Prime p).one_lt ctx.within ctx.initial ctx.cubic ctx.initialValid ctx.degreeBound
    wide ctx.cubicBound a aBound root rootBound
  have correct := SchoofPreparedInitializationWork.execute_correct ctx.csharp p ctx.initial ctx.cubic ctx.initialValid a root
  have xCorrect := SchoofPreparedInitializationWork.stored_x_manual ctx.csharp p ctx.initial ctx.cubic ctx.initialValid a root
  refine ⟨actual.1,xCorrect,?_,actual.2.2.1,?_,actual.2.2.2.1,correct,
    SchoofUnitCacheInvariantWork.empty p height width ctx.initial ctx.cubic⟩
  · intro host
    rw [show (initializeValues ctx a root).x=SchoofCubicCacheWork.manual p ctx.initial [0,1] from xCorrect host]
    exact SchoofReductionWrapperWork.result_canonical p (Fact.out : Nat.Prime p).pos true ctx.initial [0,1]
  · intro raw stored host
    exact SchoofPreparedInitializationWork.stored_root_ready ctx.csharp p (Fact.out : Nat.Prime p).pos ctx.initial ctx.cubic a root host raw stored

def initialBudget (ctx : Context p height width) : Nat :=
  SchoofPreparedInitializationWork.budget ctx.csharp height ctx.initial.length width+
    (if ctx.csharp then missBudget height ctx.initial.length width else 0)

theorem initialization_work (ctx : Context p height width) (wide : 2≤width)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw) :
    (initializeValues ctx a root).cost+potential height ctx.initial.length width (initializeValues ctx a root).state≤ initialBudget ctx := by
  have actual := SchoofPreparedInitializationWork.execute_closed ctx.csharp p height width
    (Fact.out : Nat.Prime p).one_lt ctx.within ctx.initial ctx.cubic ctx.initialValid ctx.degreeBound
    wide ctx.cubicBound a aBound root rootBound
  have exactPotential := SchoofConstructedFrobeniusWork.initialization_potential ctx.csharp p height
    ctx.initial.length width ctx.initial ctx.cubic a root
  change potential height ctx.initial.length width (initializeValues ctx a root).state=_ at exactPotential
  rw [exactPotential]
  exact Nat.add_le_add_right actual.2.2.2.2 _

theorem generated_point (ctx : Context p height width) (wide : 2≤width)
    (prepared : SchoofPreparedInitializationWork.Prepared) (generated : Generated ctx prepared) :
    GoodPoint p height width (SchoofPreparedPointReads.readPoint ctx prepared.x prepared.root prepared.state).value ∧
      Valid ctx ⟨(SchoofPreparedPointReads.readPoint ctx prepared.x prepared.root prepared.state).state,[]⟩ ∧
      (SchoofPreparedPointReads.readPoint ctx prepared.x prepared.root prepared.state).cost≤SchoofPreparedPointReads.budget ctx := by
  have actual := SchoofPreparedPointReads.read_point_closed ctx wide prepared.x generated.xBound generated.xReady
    prepared.root generated.rootBound (fun raw stored host => (generated.rootReady raw stored host).1)
    prepared.state generated.valid.1 generated.valid.2.1
  exact ⟨actual.1,⟨actual.2.1,actual.2.2.1,SchoofUnitCacheInvariantWork.empty p height width ctx.initial ctx.cubic⟩,actual.2.2.2⟩

theorem generated_point_reference (ctx : Context p height width)
    (prepared : SchoofPreparedInitializationWork.Prepared) (generated : Generated ctx prepared) :
    (SchoofPreparedPointReads.readPoint ctx prepared.x prepared.root prepared.state).value=
      SchoofPreparedPointReads.pointReference ctx prepared.root :=
  SchoofPreparedPointReads.read_point_reference ctx prepared.x generated.xCorrect prepared.root generated.rootReady prepared.state generated.valid.2.1

end Cryptopals.SchoofPreparedStartContracts
