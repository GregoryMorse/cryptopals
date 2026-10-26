import SchoofPreparedAttemptWork

set_option autoImplicit false

/-! A full fresh component attempt from original signed coefficients.
Monic normalization, initialization, initial getters, signed Frobenius,
remainder and every reached point/scan/selection prefix are composed.
The context, point shape and runtime contracts are computed and derived. -/
namespace Cryptopals.SchoofConstructedPointAttempt

open SchoofSignedProductWork SchoofCubicCacheWork SchoofPointRuntime
open SchoofPreparedStartContracts SchoofPreparedAttemptWork SchoofReachedWork

abbrev Value := SchoofPairProductWork.Value

variable {p height width : Nat} [Fact (Nat.Prime p)]

noncomputable def execute (csharp : Bool) (within : p<2^height) (original cubic : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (positive : 0<original.length)
    (originalBound : Bounded height width (original++[lead])) (cubicBound : Bounded height width cubic)
    (field : Int) (ell : Nat) (a : Int) (root : Option (List Int)) : Report Runtime Value Result :=
  let ctx := context csharp within original cubic lead nonzero positive originalBound cubicBound
  let actual := SchoofPreparedAttemptWork.execute ctx field ell a root
  ⟨actual.result,actual.state,SchoofModulusConstructionWork.cost csharp p original lead nonzero+actual.cost⟩

def budget (csharp : Bool) (ctx : Context p height width) (field : Int) (ell fieldBits indexBits : Nat) : Nat :=
  SchoofModulusConstructionWork.budget csharp height width+SchoofPreparedAttemptWork.budget ctx field ell fieldBits indexBits

theorem constructed_closed (csharp : Bool) (within : p<2^height) (original cubic : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (positive : 0<original.length)
    (originalBound : Bounded height width (original++[lead])) (cubicBound : Bounded height width cubic)
    (wide : 2≤width) (field : Int) (ell fieldBits indexBits : Nat)
    (fieldBound : field.natAbs.size≤fieldBits) (indexBound : ell.size≤ indexBits)
    (a : Int) (aBound : a.natAbs.size≤height) (root : Option (List Int))
    (rootBound : ∀ raw, root=some raw → Bounded height width raw) :
    let ctx := context csharp within original cubic lead nonzero positive originalBound cubicBound
    let actual := execute csharp within original cubic lead nonzero positive originalBound cubicBound field ell a root
    let q := SchoofPointTraceWork.traceQueries field.toNat ell
    actual.result=SchoofPreparedAttemptWork.reference ctx field ell a root ∧ Valid ctx actual.state ∧ entries actual.state≤q ∧
      (∀ result, actual.result=.ok result → ResultGood ell result) ∧
      actual.cost+statePotential ctx actual.state≤budget csharp ctx field ell fieldBits indexBits+q*queryBudget ctx q := by
  let ctx := context csharp within original cubic lead nonzero positive originalBound cubicBound
  have actual := SchoofPreparedAttemptWork.execute_closed ctx wide field ell fieldBits indexBits fieldBound indexBound a aBound root rootBound
  have normalization := SchoofModulusConstructionWork.cost_bound csharp p height width within original lead nonzero originalBound
  refine ⟨actual.1,actual.2.1,actual.2.2.1,actual.2.2.2.1,?_⟩
  change SchoofModulusConstructionWork.cost csharp p original lead nonzero+
    (SchoofPreparedAttemptWork.execute ctx field ell a root).cost+
      statePotential ctx (SchoofPreparedAttemptWork.execute ctx field ell a root).state≤_
  have tail := actual.2.2.2.2
  unfold budget
  change _≤SchoofModulusConstructionWork.budget csharp height width+
    SchoofPreparedAttemptWork.budget ctx field ell fieldBits indexBits+
      SchoofPointTraceWork.traceQueries field.toNat ell*queryBudget ctx (SchoofPointTraceWork.traceQueries field.toNat ell)
  omega

theorem initialization_guard_iff (ctx : Context p height width) (a : Int) (root : Option (List Int)) :
    (initializeValues ctx a root).accepted=true ↔ ctx.csharp=true ∨
      ∀ raw, root=some raw → SchoofConstructedFrobeniusWork.RootLaw p ctx.initial ctx.cubic raw :=
  SchoofConstructedFrobeniusWork.initialization_acceptance_iff ctx.csharp p ctx.initial ctx.cubic ctx.initialValid a root

theorem positive_query_bound (field : Int) (ell : Nat) (positive : 0<ell) :
    SchoofPointTraceWork.traceQueries field.toNat ell=8*Nat.size (field.toNat%ell)+10*ell :=
  SchoofPointTraceWork.positive_query_bound field.toNat ell positive

noncomputable def curveExecute (csharp : Bool) (within : p<2^height) (original : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (positive : 0<original.length)
    (originalBound : Bounded height width (original++[lead])) (wide : 4≤width)
    (field : Int) (ell : Nat) (a b : Int) (aBound : a.natAbs.size≤height) (bBound : b.natAbs.size≤height)
    (root : Option (List Int)) : Report Runtime Value Result :=
  execute csharp within original [b,a,0,1] lead nonzero positive originalBound
    (SchoofConstructedFrobeniusWork.cubic_bound p height width (Fact.out : Nat.Prime p).one_lt within wide a b aBound bBound)
    field ell a root

theorem curve_closed (csharp : Bool) (within : p<2^height) (original : List Int)
    (lead : Int) (nonzero : (lead : ZMod p)≠0) (positive : 0<original.length)
    (originalBound : Bounded height width (original++[lead])) (wide : 4≤width)
    (field : Int) (ell fieldBits indexBits : Nat) (fieldBound : field.natAbs.size≤fieldBits) (indexBound : ell.size≤ indexBits)
    (a b : Int) (aBound : a.natAbs.size≤height) (bBound : b.natAbs.size≤height)
    (root : Option (List Int)) (rootBound : ∀ raw, root=some raw → Bounded height width raw) :
    let cubicBound := SchoofConstructedFrobeniusWork.cubic_bound p height width (Fact.out : Nat.Prime p).one_lt within wide a b aBound bBound
    let ctx := context csharp within original [b,a,0,1] lead nonzero positive originalBound cubicBound
    let actual := curveExecute csharp within original lead nonzero positive originalBound wide field ell a b aBound bBound root
    let q := SchoofPointTraceWork.traceQueries field.toNat ell
    actual.result=SchoofPreparedAttemptWork.reference ctx field ell a root ∧ Valid ctx actual.state ∧ entries actual.state≤q ∧
      (∀ result, actual.result=.ok result → ResultGood ell result) ∧
      actual.cost+statePotential ctx actual.state≤budget csharp ctx field ell fieldBits indexBits+q*queryBudget ctx q :=
  constructed_closed csharp within original [b,a,0,1] lead nonzero positive originalBound
    (SchoofConstructedFrobeniusWork.cubic_bound p height width (Fact.out : Nat.Prime p).one_lt within wide a b aBound bBound)
    (by omega) field ell fieldBits indexBits fieldBound indexBound a aBound root rootBound

end Cryptopals.SchoofConstructedPointAttempt
