import SEACoefficientArrayAgreement
import SEACoefficientDirectCompletion
import SEACoefficientCompareWork
import SEACoefficientBufferWork

set_option autoImplicit false
set_option Elab.async false

/-! The complete direct/ODE consistency check, with actual computed
buffers passed once to the short-circuit comparison. Every failure keeps
the work already performed. ODE container work is conservatively reserved
even on a failed arithmetic prefix. Budgets use only original inputs.
This is an algorithmic arithmetic/control model, not a host-library proof. -/
namespace Cryptopals.SEACoefficientCheckedWork

def Valid (p precision : Nat) (values : List Int) : Prop :=
  values.length=precision+1 ∧ SEASeriesReductionWork.Bounded values p.size

def direct (csharp : Bool) (p precision : Nat) (a b : Int) : SEAWorkResult.Result (List Int) :=
  let done := SEACoefficientDirectLoopWork.compute csharp p precision a b
  ⟨done.value.map (SEACoefficientDirectStructure.values precision),done.work⟩

def ode (csharp : Bool) (p precision : Nat) (a b : Int) : SEAWorkResult.Result (List Int) :=
  let done := SEACoefficientOdeLoopWork.run csharp p a b precision
  ⟨done.value.map (SEACoefficientOdeStructure.values precision),
    done.work+SEACoefficientBufferWork.work csharp precision⟩

def checked (left right : List Int) : SEAWorkResult.Result (List Int) :=
  let report := SEACoefficientCompareWork.compare left right
  ⟨if report.equal then some left else none,report.work+2⟩

def compute (directCsharp odeCsharp : Bool) (p precision : Nat) (a b : Int) : SEAWorkResult.Result (List Int) :=
  SEAWorkResult.bind (direct directCsharp p precision a b) fun left =>
    SEAWorkResult.bind (ode odeCsharp p precision a b) (checked left)

def odeBudget (p parameterBits precision : Nat) : Nat :=
  SEACoefficientOdeLoopWork.budget p parameterBits precision precision+
    SEACoefficientBufferWork.budget precision

def budget (p parameterBits precision : Nat) : Nat :=
  SEACoefficientDirectLoopWork.budget p parameterBits precision+odeBudget p parameterBits precision+
    SEACoefficientCompareWork.budget (precision+1) p.size+4

attribute [local irreducible] SEACoefficientDirectLoopWork.compute SEACoefficientOdeLoopWork.run
attribute [local irreducible] SEACoefficientDirectLoopWork.budget SEACoefficientOdeLoopWork.budget
attribute [local irreducible] SEACoefficientBufferWork.work SEACoefficientBufferWork.budget

theorem direct_bounded (csharp : Bool) (p parameterBits precision : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    SEAWorkResult.Bounded (Valid p precision) (SEACoefficientDirectLoopWork.budget p parameterBits precision)
      (direct csharp p precision a b) := by
  refine ⟨SEACoefficientDirectLoopWork.complete_cost csharp p parameterBits precision (Fact.out : Nat.Prime p).pos a b ha hb,?_⟩
  intro values returned
  dsimp only [direct] at returned
  cases found : (SEACoefficientDirectLoopWork.compute csharp p precision a b).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some cells =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    rw [← returned]
    refine ⟨SEACoefficientDirectStructure.values_length precision cells,?_⟩
    intro value member
    obtain ⟨i,hi⟩ := List.mem_ofFn.mp member
    rw [← hi]
    exact SchoofCrtStepWork.canonical_bits _ p p.size
      (SEACoefficientDirectLoopWork.returned_canonical csharp p parameterBits precision (Fact.out : Nat.Prime p).pos a b ha hb cells found i) (Nat.le_refl _)

theorem ode_bounded (csharp : Bool) (p parameterBits precision : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    SEAWorkResult.Bounded (Valid p precision) (odeBudget p parameterBits precision) (ode csharp p precision a b) := by
  have rows := SEACoefficientOdeLoopWork.complete_cost csharp p parameterBits precision (Fact.out : Nat.Prime p).pos a b ha hb
  have containers := SEACoefficientBufferWork.complete_cost csharp precision
  refine ⟨Nat.add_le_add rows containers,?_⟩
  intro values returned
  dsimp only [ode] at returned
  cases found : (SEACoefficientOdeLoopWork.run csharp p a b precision).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some cells =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    rw [← returned]
    refine ⟨SEACoefficientOdeStructure.values_length precision cells,?_⟩
    intro value member
    obtain ⟨i,hi⟩ := List.mem_ofFn.mp member
    rw [← hi]
    exact SchoofCrtStepWork.canonical_bits _ p p.size
      (SEACoefficientOdeStructure.coefficient_canonical p (Fact.out : Nat.Prime p).pos cells
        (SEACoefficientOdeStructure.returned_run_canonical csharp p (Fact.out : Nat.Prime p).pos a b precision cells found) i) (Nat.le_refl _)

theorem checked_bounded (p precision : Nat) (left right : List Int)
    (hl : Valid p precision left) (hr : Valid p precision right) :
    SEAWorkResult.Bounded (Valid p precision) (SEACoefficientCompareWork.budget (precision+1) p.size+2)
      (checked left right) := by
  have cost := SEACoefficientCompareWork.width_cost left right (precision+1) p.size hl.2 hr.2
    (by rw [hl.1,hr.1]; omega)
  refine ⟨Nat.add_le_add_right cost 2,?_⟩
  intro answer returned
  dsimp only [checked] at returned
  split at returned
  · cases Option.some.inj returned
    exact hl
  · contradiction

theorem complete_bounded (directCsharp odeCsharp : Bool) (p parameterBits precision : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    SEAWorkResult.Bounded (Valid p precision) (budget p parameterBits precision)
      (compute directCsharp odeCsharp p precision a b) := by
  have initial := direct_bounded directCsharp p parameterBits precision a b ha hb
  have combined := SEAWorkResult.bind_bounded (Valid p precision) (Valid p precision)
    (SEACoefficientDirectLoopWork.budget p parameterBits precision)
    (odeBudget p parameterBits precision+(SEACoefficientCompareWork.budget (precision+1) p.size+2)+1)
    (direct directCsharp p precision a b) (fun left => SEAWorkResult.bind (ode odeCsharp p precision a b) (checked left))
    initial (fun left hl => SEAWorkResult.bind_bounded (Valid p precision) (Valid p precision) _ _ _ _
      (ode_bounded odeCsharp p parameterBits precision a b ha hb)
      (fun right hr => checked_bounded p precision left right hl hr))
  apply SEAWorkResult.bounded_mono _ _ _ _ combined
  unfold budget
  omega

theorem complete_cost (directCsharp odeCsharp : Bool) (p parameterBits precision : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    (compute directCsharp odeCsharp p precision a b).work ≤ budget p parameterBits precision :=
  (complete_bounded directCsharp odeCsharp p parameterBits precision a b ha hb).1

theorem checked_equal (values : List Int) : (checked values values).value=some values := by
  have same := (SEACoefficientCompareWork.equal_iff values values).mpr rfl
  simp only [checked,same,ite_true]

theorem returned_witness (directCsharp odeCsharp : Bool) (p precision : Nat) (a b : Int) (answer : List Int)
    (returned : (compute directCsharp odeCsharp p precision a b).value=some answer) :
    ∃ cells, (SEACoefficientDirectLoopWork.compute directCsharp p precision a b).value=some cells ∧
      answer=SEACoefficientDirectStructure.values precision cells := by
  obtain ⟨left,first,later⟩ := SEAWorkResult.returned_bind _ _ answer returned
  obtain ⟨right,_,last⟩ := SEAWorkResult.returned_bind _ _ answer later
  dsimp only [direct] at first
  cases found : (SEACoefficientDirectLoopWork.compute directCsharp p precision a b).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at first
  | some cells =>
    simp only [found,Option.map_some,Option.some.injEq] at first
    dsimp only [checked] at last
    split at last
    · exact ⟨cells,rfl,(Option.some.inj last).symm.trans first.symm⟩
    · contradiction

theorem returns_of_characteristic (directCsharp odeCsharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (bound : 2*precision+3<p) : ∃ answer, (compute directCsharp odeCsharp p precision a b).value=some answer := by
  obtain ⟨cells,first⟩ := SEACoefficientDirectCompletion.compute_returns directCsharp p precision a b bound
  obtain ⟨frame,second⟩ := SEACoefficientOdeCompletion.run_returns odeCsharp p precision a b bound
  have same := SEACoefficientArrayAgreement.returned_arrays_equal directCsharp odeCsharp p precision a b bound cells frame first second
  have left : (direct directCsharp p precision a b).value=some (SEACoefficientDirectStructure.values precision cells) := by
    simp only [direct,first,Option.map_some]
  have right : (ode odeCsharp p precision a b).value=some (SEACoefficientOdeStructure.values precision frame) := by
    simp only [ode,second,Option.map_some]
  refine ⟨SEACoefficientDirectStructure.values precision cells,?_⟩
  rw [compute,SEAWorkResult.bind_success _ _ _ left,SEAWorkResult.bind_success _ _ _ right]
  rw [← same]
  exact checked_equal _

theorem return_iff_characteristic (directCsharp odeCsharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)]
    (large : 3<p) (a b : Int) :
    (∃ answer, (compute directCsharp odeCsharp p precision a b).value=some answer) ↔ 2*precision+3<p := by
  constructor
  · rintro ⟨answer,returned⟩
    obtain ⟨cells,found,_⟩ := returned_witness directCsharp odeCsharp p precision a b answer returned
    exact (SEACoefficientDirectCompletion.compute_return_iff_characteristic directCsharp p precision large a b).mp ⟨cells,found⟩
  · exact returns_of_characteristic directCsharp odeCsharp p precision a b

theorem crossed_characteristic_rejects (directCsharp odeCsharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)]
    (large : 3<p) (a b : Int) (crossed : p ≤ 2*precision+3) :
    (compute directCsharp odeCsharp p precision a b).value=none := by
  cases found : (compute directCsharp odeCsharp p precision a b).value with
  | none => rfl
  | some answer =>
    have bound := (return_iff_characteristic directCsharp odeCsharp p precision large a b).mp ⟨answer,found⟩
    omega

theorem returned_coefficient (directCsharp odeCsharp : Bool) (p precision : Nat) [Fact (Nat.Prime p)]
    (a b : Int) (answer : List Int) (returned : (compute directCsharp odeCsharp p precision a b).value=some answer)
    (k : Nat) (within : k ≤ precision) :
    (answer.getD k 0 : ZMod p)=SEAWeierstrassConvolution59.directCoefficient (a : ZMod p) (b : ZMod p) k := by
  obtain ⟨cells,found,rfl⟩ := returned_witness directCsharp odeCsharp p precision a b answer returned
  exact SEACoefficientDirectLoopMeaning.returned_values_field directCsharp p precision a b cells found k within

end Cryptopals.SEACoefficientCheckedWork
