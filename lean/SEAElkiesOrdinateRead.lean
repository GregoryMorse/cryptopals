import SchoofProjectionWork

set_option autoImplicit false

/-! Exact ordinate reads for the signed Elkies scan. Python reads its
stored value. C# returns the symbolic ordinate or reduces the stored raw
linear root afresh on each property read. No cubic load is invented. -/
namespace Cryptopals.SEAElkiesOrdinateRead

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofCubicCacheWork SchoofPreparationPrimitivesWork
open SchoofPairProductWork

def symbolic : Value := ([],[1])

def stored (root : Option (List Int)) : Value :=
  match root with
  | none => symbolic
  | some value => (value,[])

def execute (csharp : Bool) (p : Nat) (initial : List Int)
    (root : Option (List Int)) (state : State) : SchoofBinaryPowerWork.Step Value State :=
  if csharp then
    match root with
    | none => ⟨symbolic,state,2⟩
    | some root =>
        let reduced := reduce true p initial root state
        ⟨(reduced.value,[]),reduced.state,reduced.cost+2⟩
  else ⟨stored root,state,2⟩

def budget (height degree width : Nat) : Nat :=
  reductionBudget height degree width+2

theorem python_exact (p : Nat) (initial : List Int)
    (root : Option (List Int)) (state : State) :
    execute false p initial root state=⟨stored root,state,2⟩ := rfl

theorem symbolic_exact (csharp : Bool) (p : Nat) (initial : List Int) (state : State) :
    execute csharp p initial none state=⟨symbolic,state,2⟩ := by
  cases csharp <;> rfl

theorem stored_bounded (p height width : Nat) (oneLt : 1 < p)
    (within : p < 2^height) (widthPositive : 0 < width)
    (root : Option (List Int))
    (rootBound : ∀ values, root=some values → Bounded height width values) :
    BoundedValue height width (stored root) := by
  have empty : Bounded height width [] :=
    ⟨Nat.zero_le _,by intro cell member; cases member⟩
  cases root with
  | none =>
      exact ⟨empty,(SchoofPairPowerWork.one_bounded p height width oneLt within widthPositive).1⟩
  | some root => exact ⟨rootBound root rfl,empty⟩

theorem execute_closed (csharp : Bool) (p height width : Nat)
    (oneLt : 1 < p) (within : p < 2^height)
    (initial : List Int) (initialValid : Canonical p initial)
    (degreeBound : initial.length ≤ width) (widthPositive : 0 < width)
    (root : Option (List Int))
    (rootBound : ∀ values, root=some values → Bounded height width values)
    (state : State) (valid : BoundedState p height width state) :
    BoundedValue height width (execute csharp p initial root state).value ∧
      BoundedState p height width (execute csharp p initial root state).state ∧
      (execute csharp p initial root state).cost ≤ budget height initial.length width := by
  have empty : Bounded height width [] :=
    ⟨Nat.zero_le _,by intro cell member; cases member⟩
  cases csharp with
  | false =>
      exact ⟨stored_bounded p height width oneLt within widthPositive root rootBound,
        valid,by change 2 ≤ reductionBudget height initial.length width+2; omega⟩
  | true =>
      cases root with
      | none =>
          exact ⟨stored_bounded p height width oneLt within widthPositive none
            (by intro values impossible; cases impossible),valid,
            by change 2 ≤ reductionBudget height initial.length width+2; omega⟩
      | some root =>
          have result := reduce_closed true p height width oneLt within initial root
            initialValid degreeBound widthPositive (rootBound root rfl) state valid
          exact ⟨⟨result.1,empty⟩,result.2.1,Nat.add_le_add_right result.2.2 2⟩

theorem execute_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (root : Option (List Int)) (state : State)
    (correct : Correct p initial cubic state) :
    Correct p initial cubic (execute csharp p initial root state).state := by
  cases csharp with
  | false => exact correct
  | true =>
      cases root with
      | none => exact correct
      | some root => exact reduce_correct true p initial cubic root state correct

theorem execute_potential (csharp : Bool) (p height degree width : Nat)
    (initial : List Int) (root : Option (List Int)) (state : State) :
    potential height degree width (execute csharp p initial root state).state=
      potential height degree width state := by
  cases csharp <;> cases root <;> rfl

def manual (p : Nat) (initial : List Int) (root : Option (List Int)) : Value :=
  match root with
  | none => symbolic
  | some root => (SchoofCubicCacheWork.manual p initial root,[])

theorem execute_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial cubic : List Int) (initialValid : Canonical p initial)
    (root : Option (List Int))
    (ready : ∀ values, root=some values → csharp=false →
      normalizeFieldArray p values=values ∧ values.length ≤ initial.length)
    (state : State) (correct : Correct p initial cubic state) :
    (execute csharp p initial root state).value=manual p initial root := by
  cases csharp with
  | false =>
      cases root with
      | none => rfl
      | some root =>
          change (root,[])=(SchoofCubicCacheWork.manual p initial root,[])
          rw [SchoofProjectionWork.manual_fixed p initial root initialValid
            (ready root rfl rfl).1 (ready root rfl rfl).2]
  | true =>
      cases root with
      | none => rfl
      | some root =>
          change ((reduce true p initial root state).value,[])=_
          rw [reduce_manual true p initial cubic root initialValid state correct]
          rfl

theorem execute_canonical (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (root : Option (List Int))
    (ready : ∀ values, root=some values → csharp=false → normalizeFieldArray p values=values)
    (state : State) :
    SchoofPairPowerWork.CanonicalValue p (execute csharp p initial root state).value := by
  cases csharp with
  | false =>
      cases root with
      | none => exact ⟨rfl,SchoofCachedPowerWork.one_normalized p⟩
      | some root => exact ⟨ready root rfl rfl,rfl⟩
  | true =>
      cases root with
      | none => exact ⟨rfl,SchoofCachedPowerWork.one_normalized p⟩
      | some root => exact ⟨reduce_canonical true p (Fact.out : Nat.Prime p).pos initial root state,rfl⟩

theorem execute_length (csharp : Bool) (p : Nat) (initial : List Int)
    (positiveDegree : 0 < initial.length) (root : Option (List Int))
    (ready : ∀ values, root=some values → csharp=false → values.length ≤ initial.length)
    (state : State) :
    (execute csharp p initial root state).value.1.length ≤ initial.length ∧
      (execute csharp p initial root state).value.2.length ≤ initial.length := by
  cases csharp with
  | false =>
      cases root with
      | none => exact ⟨Nat.zero_le _,positiveDegree⟩
      | some root => exact ⟨ready root rfl rfl,Nat.zero_le _⟩
  | true =>
      cases root with
      | none => exact ⟨Nat.zero_le _,positiveDegree⟩
      | some root => exact ⟨reduce_length true p initial root state,Nat.zero_le _⟩

theorem manual_at (p : Nat) [Fact (Nat.Prime p)] {K : Type*} [Field K]
    (hom : ZMod p →+* K) (x y : K) (initial : List Int)
    (initialValid : Canonical p initial)
    (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (root : Option (List Int))
    (rootMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y) :
    SchoofPairPowerMeaning.evaluatePair p hom x y (manual p initial root)=y := by
  cases root with
  | none =>
      simp [manual,symbolic,SchoofPairPowerMeaning.evaluatePair,SchoofPairPowerMeaning.polyAt,
        denote,castCoefficients,SchoofTorsionRing.fromCoefficients_cons,SchoofTorsionRing.fromCoefficients_empty]
  | some root =>
      simp only [manual,SchoofPairPowerMeaning.evaluatePair,
        SchoofPairPowerMeaning.cubic_at p hom x initial root initialValid modulusRoot,
        rootMeaning root rfl]
      have empty : SchoofPairPowerMeaning.polyAt p hom x []=0 := by
        simp [SchoofPairPowerMeaning.polyAt,denote,castCoefficients,SchoofTorsionRing.fromCoefficients_empty]
      rw [empty,zero_mul,add_zero]

theorem execute_at (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)]
    {K : Type*} [Field K] (hom : ZMod p →+* K) (x y : K)
    (initial cubic : List Int) (initialValid : Canonical p initial)
    (modulusRoot : (denote p (initial++[1])).eval₂ hom x=0)
    (root : Option (List Int))
    (ready : ∀ values, root=some values → csharp=false →
      normalizeFieldArray p values=values ∧ values.length ≤ initial.length)
    (rootMeaning : ∀ values, root=some values → SchoofPairPowerMeaning.polyAt p hom x values=y)
    (state : State) (correct : Correct p initial cubic state) :
    SchoofPairPowerMeaning.evaluatePair p hom x y (execute csharp p initial root state).value=y := by
  rw [execute_manual csharp p initial cubic initialValid root ready state correct]
  exact manual_at p hom x y initial initialValid modulusRoot root rootMeaning

end Cryptopals.SEAElkiesOrdinateRead
