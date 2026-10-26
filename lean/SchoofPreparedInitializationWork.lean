import SchoofModulusConstructionWork

set_option autoImplicit false

/-! Generated eager Python and lazy C# prepared values. The Python root
check is explicit; the C# primary constructor stores its raw root and has
no invented validation branch. All initialization work and state are kept. -/
namespace Cryptopals.SchoofPreparedInitializationWork

open SchoofIntBridge SchoofCanonicalCoefficients SchoofFixedCanonicalArrays
open SchoofSignedProductWork SchoofModularProductWork SchoofCubicCacheWork
open SchoofPreparationPrimitivesWork

def same : List Int → List Int → Bool
  | [],[] => true
  | left::ls,right::rs => (left==right) && same ls rs
  | _,_ => false

theorem same_iff (left right : List Int) : same left right=true ↔ left=right := by
  induction left generalizing right with
  | nil => cases right <;> simp [same]
  | cons head tail ih => cases right <;> simp [same,ih]

def comparisonCost (left right : List Int) : Nat :=
  ((List.range (max left.length right.length)).map (fun index =>
    SchoofSchoolbookWork.charge (cell left index) (cell right index)+3)).sum+left.length+right.length+4

def comparisonBudget (height width : Nat) : Nat := width*((2*height+1)^2+5)+4

theorem comparison_cost_bound (height width : Nat) (left right : List Int)
    (hl : Bounded height width left) (hr : Bounded height width right) :
    comparisonCost left right ≤ comparisonBudget height width := by
  have rows := SchoofSubtractionRowWork.sum_map_bound (List.range (max left.length right.length))
    (fun index => SchoofSchoolbookWork.charge (cell left index) (cell right index)+3)
    ((2*height+1)^2+3) (by
      intro index _
      have bound := SchoofSubtractionRowWork.charge_of_sizes _ _ height height
        (SchoofNewtonStepWork.cell_bits left height index hl.2) (SchoofNewtonStepWork.cell_bits right height index hr.2)
      have equal : height+height+1=2*height+1 := by omega
      rw [equal] at bound
      omega)
  have length : max left.length right.length ≤ width := by have := hl.1; have := hr.1; omega
  simp only [List.length_range] at rows
  have scaled := Nat.mul_le_mul_right ((2*height+1)^2+3) length
  unfold comparisonCost comparisonBudget
  simp only [Nat.mul_add] at *
  have := hl.1
  have := hr.1
  omega

def fresh : State := ⟨SchoofCachedPowerWork.fresh,none⟩

theorem fresh_correct (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int) :
    Correct p initial cubic fresh := by
  exact ⟨SchoofCachedPowerWork.fresh_reciprocal p initial,by intro value impossible; cases impossible⟩

theorem fresh_bounded (p height width : Nat) (oneLt : 1 < p) (widthPositive : 0 < width) :
    BoundedState p height width fresh := by
  exact ⟨SchoofCachedPowerWork.fresh_bounded p width oneLt widthPositive,by intro value impossible; cases impossible⟩

structure Prepared where
  x : List Int
  curveA : List Int
  root : Option (List Int)
  state : State
  accepted : Bool
  cost : Nat

def eager (p : Nat) (initial cubic : List Int) (a : Int) (root : Option (List Int)) : Prepared :=
  let x := reduce false p initial [0,1] fresh
  let f := load false p initial cubic x.state
  let curveA := reduce false p initial [a] f.state
  match root with
  | none => ⟨x.value,curveA.value,none,curveA.state,true,x.cost+f.cost+curveA.cost+12⟩
  | some root =>
      let prepared := reduce false p initial root curveA.state
      let square := multiply false p initial prepared.value prepared.value prepared.state
      ⟨x.value,curveA.value,some prepared.value,square.state,same square.value f.value,
        x.cost+f.cost+curveA.cost+prepared.cost+square.cost+comparisonCost square.value f.value+20⟩

def execute (csharp : Bool) (p : Nat) (initial cubic : List Int) (a : Int) (root : Option (List Int)) : Prepared :=
  if csharp then ⟨[],[],root,fresh,true,12⟩ else eager p initial cubic a root

def budget (csharp : Bool) (height degree width : Nat) : Nat :=
  if csharp then 12 else 3*reductionBudget height degree width+missBudget height degree width+
    SchoofModularProductWork.budget height degree width+comparisonBudget height width+22

theorem literal_bounds (p height width : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (wide : 2 ≤ width) (a : Int) (aBound : a.natAbs.size ≤ height) :
    Bounded height width [0,1] ∧ Bounded height width [a] := by
  constructor
  · apply canonical_bounded p height width within
    · intro value member
      simp only [List.mem_cons,List.not_mem_nil,or_false] at member
      rcases member with rfl|rfl <;> constructor <;> omega
    · simpa only [List.length_cons,List.length_nil] using wide
  · exact ⟨by simp only [List.length_singleton]; omega,
      by intro value member; rw [List.mem_singleton] at member; simpa only [member] using aBound⟩

theorem eager_closed (p height width : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (initial cubic : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width) (wide : 2 ≤ width)
    (cubicBound : Bounded height width cubic) (a : Int) (aBound : a.natAbs.size ≤ height)
    (root : Option (List Int)) (rootBound : ∀ values, root=some values → Bounded height width values) :
    let result := eager p initial cubic a root
    Bounded height width result.x ∧ Bounded height width result.curveA ∧
      (∀ values, result.root=some values → Bounded height width values) ∧
      BoundedState p height width result.state ∧ result.cost ≤ budget false height initial.length width := by
  let x := reduce false p initial [0,1] fresh
  let f := load false p initial cubic x.state
  let curveA := reduce false p initial [a] f.state
  have literals := literal_bounds p height width oneLt within wide a aBound
  have hx := reduce_closed false p height width oneLt within initial [0,1] initialValid degreeBound (by omega) literals.1 fresh (fresh_bounded p height width oneLt (by omega))
  have hf := load_bounded false p height width (by omega) within initial cubic degreeBound cubicBound x.state hx.2.1
  have fcost := load_cost_bound false p height width oneLt within initial cubic initialValid degreeBound (by omega) cubicBound x.state hx.2.1
  have miss : x.state.cubic=none := rfl
  simp only [miss,Option.isSome_none,Bool.false_eq_true,↓reduceIte] at fcost
  have ha := reduce_closed false p height width oneLt within initial [a] initialValid degreeBound (by omega) literals.2 f.state hf.2
  cases root with
  | none =>
      refine ⟨hx.1,ha.1,?_,ha.2.1,?_⟩
      · intro values impossible; cases impossible
      · change x.cost+f.cost+curveA.cost+12 ≤ _
        have xc : x.cost ≤ reductionBudget height initial.length width := hx.2.2
        have fc : f.cost ≤ missBudget height initial.length width := fcost
        have ac : curveA.cost ≤ reductionBudget height initial.length width := ha.2.2
        unfold budget
        simp only [Bool.false_eq_true,↓reduceIte]
        omega
  | some root =>
      let prepared := reduce false p initial root curveA.state
      let square := multiply false p initial prepared.value prepared.value prepared.state
      have hr := reduce_closed false p height width oneLt within initial root initialValid degreeBound (by omega) (rootBound root rfl) curveA.state ha.2.1
      have hs := multiply_closed false p height width oneLt within initial initialValid degreeBound (by omega) prepared.value prepared.value prepared.state hr.1 hr.1 hr.2.1
      refine ⟨hx.1,ha.1,?_,hs.2.1,?_⟩
      · intro values equality
        have equal := Option.some.inj equality
        rw [← equal]
        exact hr.1
      · change x.cost+f.cost+curveA.cost+prepared.cost+square.cost+comparisonCost square.value f.value+20 ≤ _
        have xc : x.cost ≤ reductionBudget height initial.length width := hx.2.2
        have fc : f.cost ≤ missBudget height initial.length width := fcost
        have ac : curveA.cost ≤ reductionBudget height initial.length width := ha.2.2
        have rc : prepared.cost ≤ reductionBudget height initial.length width := hr.2.2
        have sc : square.cost ≤ SchoofModularProductWork.budget height initial.length width := hs.2.2
        have comparison := comparison_cost_bound height width square.value f.value hs.1 hf.1
        unfold budget
        simp only [Bool.false_eq_true,↓reduceIte]
        omega

theorem eager_correct (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int) (initialValid : Canonical p initial)
    (a : Int) (root : Option (List Int)) : Correct p initial cubic (eager p initial cubic a root).state := by
  let x := reduce false p initial [0,1] fresh
  let f := load false p initial cubic x.state
  let curveA := reduce false p initial [a] f.state
  have hx := reduce_correct false p initial cubic [0,1] fresh (fresh_correct p initial cubic)
  have hf := load_correct false p initial cubic initialValid x.state hx
  have ha := reduce_correct false p initial cubic [a] f.state hf
  cases root with
  | none => exact ha
  | some root =>
      let prepared := reduce false p initial root curveA.state
      have hr := reduce_correct false p initial cubic root curveA.state ha
      exact multiply_correct false p initial cubic prepared.value prepared.value prepared.state hr

theorem execute_correct (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int) (initialValid : Canonical p initial)
    (a : Int) (root : Option (List Int)) : Correct p initial cubic (execute csharp p initial cubic a root).state := by
  cases csharp
  · exact eager_correct p initial cubic initialValid a root
  · exact fresh_correct p initial cubic

theorem execute_closed (csharp : Bool) (p height width : Nat) (oneLt : 1 < p) (within : p < 2^height)
    (initial cubic : List Int) (initialValid : Canonical p initial) (degreeBound : initial.length ≤ width) (wide : 2 ≤ width)
    (cubicBound : Bounded height width cubic) (a : Int) (aBound : a.natAbs.size ≤ height)
    (root : Option (List Int)) (rootBound : ∀ values, root=some values → Bounded height width values) :
    let result := execute csharp p initial cubic a root
    Bounded height width result.x ∧ Bounded height width result.curveA ∧
      (∀ values, result.root=some values → Bounded height width values) ∧
      BoundedState p height width result.state ∧ result.cost ≤ budget csharp height initial.length width := by
  cases csharp
  · exact eager_closed p height width oneLt within initial cubic initialValid degreeBound wide cubicBound a aBound root rootBound
  · have empty : Bounded height width [] := ⟨by change (0:Nat) ≤ width; omega,by intro cell member; exact False.elim (List.not_mem_nil member)⟩
    exact ⟨empty,empty,rootBound,fresh_bounded p height width oneLt (by omega),le_refl _⟩

theorem stored_x_manual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int) (initialValid : Canonical p initial)
    (a : Int) (root : Option (List Int)) (python : csharp=false) :
    (execute csharp p initial cubic a root).x=SchoofCubicCacheWork.manual p initial [0,1] := by
  subst csharp
  cases root <;> exact reduce_manual false p initial cubic [0,1] initialValid fresh (fresh_correct p initial cubic)

theorem stored_root_ready (csharp : Bool) (p : Nat) (positive : 0 < p) (initial cubic : List Int)
    (a : Int) (root : Option (List Int)) (python : csharp=false)
    (values : List Int) (returned : (execute csharp p initial cubic a root).root=some values) :
    normalizeFieldArray p values=values ∧ values.length ≤ initial.length := by
  subst csharp
  cases root with
  | none => cases returned
  | some root =>
      have equal := Option.some.inj returned
      rw [← equal]
      exact ⟨reduce_canonical false p positive initial _ _,reduce_length false p initial _ _⟩

theorem eager_root_manual (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int) (initialValid : Canonical p initial)
    (a : Int) (root : Option (List Int)) :
    (eager p initial cubic a root).root=root.map (SchoofCubicCacheWork.manual p initial) := by
  let x := reduce false p initial [0,1] fresh
  let f := load false p initial cubic x.state
  let curveA := reduce false p initial [a] f.state
  have hx := reduce_correct false p initial cubic [0,1] fresh (fresh_correct p initial cubic)
  have hf := load_correct false p initial cubic initialValid x.state hx
  have ha := reduce_correct false p initial cubic [a] f.state hf
  cases root with
  | none => rfl
  | some root =>
      change some (reduce false p initial root curveA.state).value=some _
      rw [reduce_manual false p initial cubic root initialValid curveA.state ha]

theorem eager_acceptance_iff (p : Nat) [Fact (Nat.Prime p)] (initial cubic : List Int) (initialValid : Canonical p initial)
    (a : Int) (root : Option (List Int)) :
    (eager p initial cubic a root).accepted=true ↔
      ∀ raw, root=some raw →
        SchoofModularProductWork.manual p initial (SchoofCubicCacheWork.manual p initial raw) (SchoofCubicCacheWork.manual p initial raw)=
          SchoofCubicCacheWork.manual p initial cubic := by
  let x := reduce false p initial [0,1] fresh
  let f := load false p initial cubic x.state
  let curveA := reduce false p initial [a] f.state
  have hx := reduce_correct false p initial cubic [0,1] fresh (fresh_correct p initial cubic)
  have hf := load_correct false p initial cubic initialValid x.state hx
  have ha := reduce_correct false p initial cubic [a] f.state hf
  cases root with
  | none => simp [eager]
  | some root =>
      let prepared := reduce false p initial root curveA.state
      have hr := reduce_correct false p initial cubic root curveA.state ha
      have vr := reduce_manual false p initial cubic root initialValid curveA.state ha
      have vs := multiply_manual false p initial cubic prepared.value prepared.value initialValid prepared.state hr
      have vf := load_manual false p initial cubic initialValid x.state hx
      change prepared.value=SchoofCubicCacheWork.manual p initial root at vr
      change (same (multiply false p initial prepared.value prepared.value prepared.state).value f.value=true) ↔ _
      rw [same_iff,vs,vr]
      change f.value=SchoofCubicCacheWork.manual p initial cubic at vf
      rw [vf]
      simp only [Option.some.injEq]
      constructor
      · intro equation raw equal
        subst raw
        exact equation
      · intro all
        exact all root rfl

theorem lazy_exact (p : Nat) (initial cubic : List Int) (a : Int) (root : Option (List Int)) :
    execute true p initial cubic a root=⟨[],[],root,fresh,true,12⟩ := rfl

end Cryptopals.SchoofPreparedInitializationWork
