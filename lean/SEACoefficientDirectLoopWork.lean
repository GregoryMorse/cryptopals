import SEACoefficientOutputRanges

set_option autoImplicit false
set_option Elab.async false
set_option maxHeartbeats 2000000

/-! The direct coefficient route: zero allocation, both conditional seeds,
then rows 3 through the original precision. The once-only optional stream
retains failed work. Canonical cells give every later operand envelope. -/
namespace Cryptopals.SEACoefficientDirectLoopWork

open SchoofCrtStepWork

abbrev Cells := Nat → Int

def Canonical (p : Nat) (cells : Cells) : Prop := ∀ i, 0 ≤ cells i ∧ cells i<p
def initial : Cells := fun _ => 0

def seedStep (csharp : Bool) (p index denominator : Nat) (parameter : Int) (cells : Cells) : SEAWorkResult.Result Cells :=
  let done := SEACoefficientRowsWork.seed csharp p denominator parameter
  ⟨done.value.map (fun answer => Function.update cells index (answer 10)),done.work+4⟩

def guardedSeed (csharp : Bool) (p precision index denominator : Nat) (parameter : Int) (cells : Cells) :
    SEAWorkResult.Result Cells :=
  if index ≤ precision then
    let done := seedStep csharp p index denominator parameter cells
    ⟨done.value,done.work+charge precision index+3⟩
  else ⟨some cells,charge precision index+2⟩

def prepare (csharp : Bool) (p precision : Nat) (a b : Int) : SEAWorkResult.Result Cells :=
  SEAWorkResult.bind (guardedSeed csharp p precision 1 5 a initial)
    (guardedSeed csharp p precision 2 7 b)

def step (csharp : Bool) (p index : Nat) (cells : Cells) : SEAWorkResult.Result Cells :=
  let done := SEACoefficientRowsWork.direct csharp p index cells
  ⟨done.value.map (fun answer => Function.update cells index (answer 16)),done.work+4⟩

def rows (csharp : Bool) (p precision : Nat) (a b : Int) : Nat → SEAWorkResult.Result Cells
  | 0 => prepare csharp p precision a b
  | count+1 => SEAWorkResult.bind (rows csharp p precision a b count) (step csharp p (count+3))

def allocation (precision : Nat) : Nat := precision+1+charge precision 1+2

def compute (csharp : Bool) (p precision : Nat) (a b : Int) : SEAWorkResult.Result Cells :=
  let done := rows csharp p precision a b (precision-2)
  ⟨done.value,done.work+allocation precision+3⟩

def seedBudget (p parameterBits precision index denominator : Nat) : Nat :=
  SEACoefficientRowsWork.seedBudget p parameterBits precision denominator+
    (2*(precision.size+index.size+1)+1)^2+7

def prepareBudget (p parameterBits precision : Nat) : Nat :=
  seedBudget p parameterBits precision 1 5+seedBudget p parameterBits precision 2 7+1

def rowsBudget (p parameterBits precision count : Nat) : Nat :=
  prepareBudget p parameterBits precision+count*(SEACoefficientRowsWork.directBudget p parameterBits precision+5)

def budget (p parameterBits precision : Nat) : Nat :=
  rowsBudget p parameterBits precision (precision-2)+allocation precision+3

attribute [local irreducible] SEACoefficientRowsWork.direct SEACoefficientRowsWork.seed
attribute [local irreducible] SEACoefficientRowsWork.seedBudget SEACoefficientRowsWork.directBudget
attribute [local irreducible] seedBudget prepareBudget

theorem initial_canonical (p : Nat) (positive : 0<p) : Canonical p initial := by
  intro i
  change 0 ≤ (0 : Int) ∧ (0 : Int)<p
  exact ⟨le_refl _,by exact_mod_cast positive⟩

theorem canonical_within (p : Nat) (cells : Cells) (valid : Canonical p cells) :
    SEACoefficientSums.Within p.size cells :=
  fun i => canonical_bits (cells i) p p.size (valid i) (Nat.le_refl _)

theorem update_canonical (p : Nat) (cells : Cells) (valid : Canonical p cells) (index : Nat) (value : Int)
    (canonical : 0 ≤ value ∧ value<p) : Canonical p (Function.update cells index value) := by
  intro i
  by_cases same : i=index
  · subst i; simpa only [Function.update_self] using canonical
  · simpa only [Function.update_of_ne same] using valid i

theorem seed_step_bounded (csharp : Bool) (p parameterBits precision index denominator : Nat) (positive : 0<p)
    (parameter : Int) (fits : parameter.natAbs.size ≤ parameterBits) (cells : Cells) (valid : Canonical p cells) :
    SEAWorkResult.Bounded (Canonical p) (SEACoefficientRowsWork.seedBudget p parameterBits precision denominator+4)
      (seedStep csharp p index denominator parameter cells) := by
  have cost := SEACoefficientRowsWork.seed_complete_cost csharp p parameterBits precision denominator positive parameter fits
  refine ⟨Nat.add_le_add_right cost 4,?_⟩
  intro answer returned
  dsimp only [seedStep] at returned
  cases found : (SEACoefficientRowsWork.seed csharp p denominator parameter).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some environment =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    rw [← returned]
    exact update_canonical p cells valid index _ (SEACoefficientOutputRanges.seed_canonical csharp p denominator positive parameter environment found)

theorem guarded_seed_bounded (csharp : Bool) (p parameterBits precision index denominator : Nat) (positive : 0<p)
    (parameter : Int) (fits : parameter.natAbs.size ≤ parameterBits) (cells : Cells) (valid : Canonical p cells) :
    SEAWorkResult.Bounded (Canonical p) (seedBudget p parameterBits precision index denominator)
      (guardedSeed csharp p precision index denominator parameter cells) := by
  have check := charge_bound precision index (precision.size+index.size+1)
    (by simp only [Int.natAbs_natCast]; omega) (by simp only [Int.natAbs_natCast]; omega)
  unfold guardedSeed
  split
  · have done := seed_step_bounded csharp p parameterBits precision index denominator positive parameter fits cells valid
    refine ⟨?_,done.2⟩
    dsimp only
    unfold seedBudget
    have work := done.1
    omega
  · refine ⟨?_,?_⟩
    · dsimp only; unfold seedBudget; omega
    · intro answer returned
      cases Option.some.inj returned
      exact valid

theorem prepare_bounded (csharp : Bool) (p parameterBits precision : Nat) (positive : 0<p)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    SEAWorkResult.Bounded (Canonical p) (prepareBudget p parameterBits precision) (prepare csharp p precision a b) := by
  unfold prepareBudget prepare
  exact SEAWorkResult.bind_bounded (Canonical p) (Canonical p) _ _ _ _
    (guarded_seed_bounded csharp p parameterBits precision 1 5 positive a ha initial (initial_canonical p positive))
    (fun cells valid => guarded_seed_bounded csharp p parameterBits precision 2 7 positive b hb cells valid)

theorem step_bounded (csharp : Bool) (p parameterBits precision index : Nat) (positive : 0<p) (fits : index ≤ precision)
    (cells : Cells) (valid : Canonical p cells) :
    SEAWorkResult.Bounded (Canonical p) (SEACoefficientRowsWork.directBudget p parameterBits precision+4)
      (step csharp p index cells) := by
  have cost := SEACoefficientRowsWork.direct_complete_cost csharp p parameterBits precision index positive fits cells (canonical_within p cells valid)
  refine ⟨Nat.add_le_add_right cost 4,?_⟩
  intro answer returned
  dsimp only [step] at returned
  cases found : (SEACoefficientRowsWork.direct csharp p index cells).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some environment =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    rw [← returned]
    exact update_canonical p cells valid index _ (SEACoefficientOutputRanges.direct_canonical csharp p index positive cells environment found)

theorem rows_bounded (csharp : Bool) (p parameterBits precision count : Nat) (positive : 0<p) (fits : count ≤ precision-2)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    SEAWorkResult.Bounded (Canonical p) (rowsBudget p parameterBits precision count) (rows csharp p precision a b count) := by
  induction count with
  | zero => simpa only [rows,rowsBudget,Nat.zero_mul,Nat.add_zero] using prepare_bounded csharp p parameterBits precision positive a b ha hb
  | succ count ih =>
    have before := ih (show count ≤ precision-2 by omega)
    have composed := SEAWorkResult.bind_bounded (Canonical p) (Canonical p) (rowsBudget p parameterBits precision count)
      (SEACoefficientRowsWork.directBudget p parameterBits precision+4)
      (rows csharp p precision a b count) (step csharp p (count+3)) before
      (fun cells valid => step_bounded csharp p parameterBits precision (count+3) positive (by omega) cells valid)
    change SEAWorkResult.Bounded (Canonical p) (rowsBudget p parameterBits precision (count+1))
      (SEAWorkResult.bind (rows csharp p precision a b count) (step csharp p (count+3)))
    apply SEAWorkResult.bounded_mono _ _ _ _ composed
    simp only [rowsBudget,Nat.add_mul,Nat.one_mul]
    omega

theorem complete_bounded (csharp : Bool) (p parameterBits precision : Nat) (positive : 0<p)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    SEAWorkResult.Bounded (Canonical p) (budget p parameterBits precision) (compute csharp p precision a b) := by
  have done := rows_bounded csharp p parameterBits precision (precision-2) positive (Nat.le_refl _) a b ha hb
  refine ⟨?_,done.2⟩
  change (rows csharp p precision a b (precision-2)).work+allocation precision+3 ≤ _
  unfold budget
  have work := done.1
  omega

theorem complete_cost (csharp : Bool) (p parameterBits precision : Nat) (positive : 0<p)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    (compute csharp p precision a b).work ≤ budget p parameterBits precision :=
  (complete_bounded csharp p parameterBits precision positive a b ha hb).1

theorem returned_canonical (csharp : Bool) (p parameterBits precision : Nat) (positive : 0<p)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits)
    (answer : Cells) (returned : (compute csharp p precision a b).value=some answer) : Canonical p answer :=
  (complete_bounded csharp p parameterBits precision positive a b ha hb).2 answer returned

theorem failed_prefix_kept (csharp : Bool) (p precision : Nat) (a b : Int) (count : Nat)
    (failed : (rows csharp p precision a b count).value=none) :
    rows csharp p precision a b (count+1)=⟨none,(rows csharp p precision a b count).work+1⟩ :=
  SEAWorkResult.bind_failure _ _ failed

end Cryptopals.SEACoefficientDirectLoopWork
