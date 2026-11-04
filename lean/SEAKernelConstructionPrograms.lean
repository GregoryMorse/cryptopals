import SEAKernelCoefficientInputs
import SEAKernelHeaderWork
import SEAKernelSeriesCompose
import SEAKernelPowerMeaning
import SEAKernelExtractionChecks

set_option autoImplicit false
set_option Elab.async false

/-! The complete source kernel constructor: manual header, two checked
coefficient calls, logarithm/exponential arrays, retained powers, descending
extraction and actual final checks. Binding passes each computed value
once and retains every failed prefix. All budgets use original inputs. -/
namespace Cryptopals.SEAKernelConstructionPrograms

def degree (ell : Nat) : Nat := SEACoefficientIndices.degree ell

def degreeWork (ell : Nat) : Nat := SchoofCrtStepWork.charge ell 1+SchoofCrtStepWork.charge (ell-1 : Nat) 2+8

def degreeBudget (ell : Nat) : Nat := 2*SEAKernelSeriesPrograms.counterBudget ell+8

def header (csharp : Bool) (p ell : Nat) : SEAWorkResult.Result Unit :=
  let done := SEAKernelHeaderWork.compute csharp p ell
  ⟨if done.accepted then some () else none,done.work+(if done.accepted then degreeWork ell else 0)+3⟩

def headerBudget (p ell : Nat) : Nat := SEAKernelHeaderWork.budget p ell+degreeBudget ell+3

def afterSeries (csharp : Bool) (p d : Nat) (source : List Int) (series : SEAKernelSeriesCompose.Frame) :
    SEAWorkResult.Result (List Int) :=
  let powers := SEAKernelPowerPrograms.run csharp p d (SEAKernelPowerBuffers.unit source) d
  let eliminated := SEAKernelExtractionPrograms.run csharp p d powers.state.retained series.exponential (d+1)
  let checked := SEAKernelExtractionChecks.compute csharp d eliminated.state
  ⟨checked.value,powers.work+SEAKernelPowerBuffers.unitWork d+eliminated.work+checked.work+5⟩

def afterSeriesBudget (p d : Nat) : Nat :=
  SEAKernelPowerPrograms.budget p d d+SEAKernelPowerBuffers.unitBudget d+
    SEAKernelExtractionPrograms.budget p d (d+1)+SEAKernelExtractionChecks.budget p d+5

def afterCoefficients (csharp : Bool) (p ell d : Nat) (coordinateSum : Int) (source target : List Int) :
    SEAWorkResult.Result (List Int) :=
  SEAWorkResult.bind (SEAKernelSeriesCompose.compute csharp csharp p ell d coordinateSum (fun i => source.getD i 0) (fun i => target.getD i 0))
    (afterSeries csharp p d source)

def afterCoefficientsBudget (p parameterBits ell d : Nat) : Nat :=
  SEAKernelSeriesCompose.budget p parameterBits ell d+afterSeriesBudget p d+1

def body (csharp : Bool) (p ell d : Nat) (a b targetA targetB coordinateSum : Int) : SEAWorkResult.Result (List Int) :=
  SEAWorkResult.bind (SEAKernelCoefficientInputs.compute csharp p d a b) fun source =>
    SEAWorkResult.bind (SEAKernelCoefficientInputs.compute csharp p d targetA targetB)
      (afterCoefficients csharp p ell d coordinateSum source)

def bodyBudget (p parameterBits ell d : Nat) : Nat :=
  2*SEAKernelCoefficientInputs.budget p parameterBits d+afterCoefficientsBudget p parameterBits ell d+2

def compute (csharp : Bool) (p ell : Nat) (a b targetA targetB coordinateSum : Int) : SEAWorkResult.Result (List Int) :=
  SEAWorkResult.bind (header csharp p ell) (fun _ => body csharp p ell (degree ell) a b targetA targetB coordinateSum)

def budget (p parameterBits ell : Nat) : Nat := headerBudget p ell+bodyBudget p parameterBits ell (degree ell)+1

def Answer (p d : Nat) (values : List Int) : Prop :=
  values.length=d+1 ∧ SEAKernelNormalizeWork.Canonical p values

attribute [local irreducible] SEAKernelPowerPrograms.run SEAKernelExtractionPrograms.run SEAKernelExtractionChecks.compute
attribute [local irreducible] SEAKernelPowerPrograms.budget SEAKernelExtractionPrograms.budget SEAKernelExtractionChecks.budget
attribute [local irreducible] SEAKernelSeriesCompose.compute SEAKernelSeriesCompose.budget SEAKernelCoefficientInputs.compute SEAKernelCoefficientInputs.budget
attribute [local irreducible] SEAKernelHeaderWork.compute SEAKernelHeaderWork.budget
attribute [local irreducible] afterSeriesBudget afterCoefficientsBudget bodyBudget degreeBudget headerBudget

theorem degree_cost (ell : Nat) : degreeWork ell ≤ degreeBudget ell := by
  have subtract := SEAKernelSeriesPrograms.advance_cost ell ell (Nat.le_refl _)
  have divide := SchoofCrtStepWork.charge_bound (ell-1 : Nat) 2 (ell.size+2)
    (by simp only [Int.natAbs_natCast]; have smaller := Nat.size_le_size (Nat.sub_le ell 1); omega)
    (by change 2 ≤ ell.size+2; omega)
  unfold SEAKernelSeriesPrograms.counterBudget at subtract
  unfold degreeWork degreeBudget SEAKernelSeriesPrograms.counterBudget
  omega

theorem header_bounded (csharp : Bool) (p ell : Nat) :
    SEAWorkResult.Bounded (fun _ : Unit => (SEAKernelHeaderWork.compute csharp p ell).accepted=true)
      (headerBudget p ell) (header csharp p ell) := by
  have first := SEAKernelHeaderWork.complete_cost csharp p ell
  have dimension := degree_cost ell
  by_cases accepted : (SEAKernelHeaderWork.compute csharp p ell).accepted=true
  · refine ⟨?_,by intro value returned; exact accepted⟩
    simp only [header,accepted,ite_true]
    unfold headerBudget
    omega
  · refine ⟨?_,?_⟩
    · simp only [header,ite_eq_right accepted]
      unfold headerBudget
      omega
    · intro value returned
      simp only [header,ite_eq_right accepted,reduceCtorEq] at returned

theorem after_series_bounded (csharp : Bool) (p d : Nat) [Fact (Nat.Prime p)]
    (source : List Int) (sourceValid : SEAKernelCoefficientInputs.Valid p d source)
    (series : SEAKernelSeriesCompose.Frame) (seriesValid : SEAKernelSeriesCompose.Valid p series) :
    SEAWorkResult.Bounded (Answer p d) (afterSeriesBudget p d) (afterSeries csharp p d source series) := by
  let powers := SEAKernelPowerPrograms.run csharp p d (SEAKernelPowerBuffers.unit source) d
  let eliminated := SEAKernelExtractionPrograms.run csharp p d powers.state.retained series.exponential (d+1)
  have base := SEAKernelPowerBuffers.unit_canonical p (Fact.out : Nat.Prime p).one_lt source sourceValid.2
  have powerCost := SEAKernelPowerPrograms.complete_cost csharp p d d (Fact.out : Nat.Prime p).one_lt
    (Nat.le_refl _) _ (SEAKernelNormalizeWork.canonical_bits p _ base)
  have copyCost := SEAKernelPowerBuffers.unit_complete_cost d
  have table : SEAKernelExtractionPrograms.PowersValid p d powers.state.retained := by
    intro i within
    exact ⟨SEAKernelPowerPrograms.retained_length csharp p d _ d i within,
      SEAKernelPowerPrograms.retained_canonical csharp p d (Fact.out : Nat.Prime p).one_lt _ d i within⟩
  have eliminateCost := SEAKernelExtractionPrograms.complete_cost csharp p d (d+1) (Fact.out : Nat.Prime p).pos
    (Nat.le_refl _) powers.state.retained table series.exponential seriesValid.2
  have good := SEAKernelExtractionPrograms.run_valid csharp p d (Fact.out : Nat.Prime p).pos powers.state.retained
    series.exponential seriesValid.2 (d+1)
  have checkCost := SEAKernelExtractionChecks.complete_cost csharp p d eliminated.state good
  refine ⟨?_,?_⟩
  · change powers.work+SEAKernelPowerBuffers.unitWork d+eliminated.work+
      (SEAKernelExtractionChecks.compute csharp d eliminated.state).work+5 ≤ _
    unfold afterSeriesBudget
    change powers.work ≤ _ at powerCost
    change eliminated.work ≤ _ at eliminateCost
    omega
  · intro answer returned
    have same := SEAKernelExtractionChecks.returned_value csharp d eliminated.state answer returned
    rw [same]
    refine ⟨SEAKernelExtractionChecks.values_length d eliminated.state.kernel,?_⟩
    intro value member
    obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
    exact good.2 i

theorem after_coefficients_bounded (csharp : Bool) (p parameterBits ell d : Nat) [Fact (Nat.Prime p)]
    (level : d ≤ ell) (coordinateSum : Int) (fits : coordinateSum.natAbs.size ≤ parameterBits)
    (source target : List Int) (sourceValid : SEAKernelCoefficientInputs.Valid p d source)
    (targetValid : SEAKernelCoefficientInputs.Valid p d target) :
    SEAWorkResult.Bounded (Answer p d) (afterCoefficientsBudget p parameterBits ell d)
      (afterCoefficients csharp p ell d coordinateSum source target) := by
  have first := SEAKernelSeriesCompose.complete_bounded csharp csharp p parameterBits ell d level coordinateSum fits _ _
    (SEAKernelNormalizeWork.canonical_getD p (Fact.out : Nat.Prime p).pos source sourceValid.2)
    (SEAKernelNormalizeWork.canonical_getD p (Fact.out : Nat.Prime p).pos target targetValid.2)
  unfold afterCoefficientsBudget
  exact SEAWorkResult.bind_bounded (SEAKernelSeriesCompose.Valid p) (Answer p d) _ _ _ _ first
    (fun series valid => after_series_bounded csharp p d source sourceValid series valid)

theorem body_bounded (csharp : Bool) (p parameterBits ell d : Nat) [Fact (Nat.Prime p)]
    (positive : 1 ≤ d) (level : d ≤ ell) (a b targetA targetB coordinateSum : Int)
    (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits)
    (hA : targetA.natAbs.size ≤ parameterBits) (hB : targetB.natAbs.size ≤ parameterBits)
    (hs : coordinateSum.natAbs.size ≤ parameterBits) :
    SEAWorkResult.Bounded (Answer p d) (bodyBudget p parameterBits ell d) (body csharp p ell d a b targetA targetB coordinateSum) := by
  have first := SEAKernelCoefficientInputs.complete_bounded csharp p parameterBits d positive a b ha hb
  have combined := SEAWorkResult.bind_bounded (SEAKernelCoefficientInputs.Valid p d) (Answer p d)
    (SEAKernelCoefficientInputs.budget p parameterBits d)
    (SEAKernelCoefficientInputs.budget p parameterBits d+afterCoefficientsBudget p parameterBits ell d+1) _ _ first
    (fun source sourceValid => SEAWorkResult.bind_bounded (SEAKernelCoefficientInputs.Valid p d) (Answer p d) _ _ _ _
      (SEAKernelCoefficientInputs.complete_bounded csharp p parameterBits d positive targetA targetB hA hB)
      (fun target targetValid => after_coefficients_bounded csharp p parameterBits ell d level coordinateSum hs source target sourceValid targetValid))
  apply SEAWorkResult.bounded_mono _ _ _ _ combined
  unfold bodyBudget
  omega

theorem complete_bounded (csharp : Bool) (p parameterBits ell : Nat) [Fact (Nat.Prime p)]
    (a b targetA targetB coordinateSum : Int)
    (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits)
    (hA : targetA.natAbs.size ≤ parameterBits) (hB : targetB.natAbs.size ≤ parameterBits)
    (hs : coordinateSum.natAbs.size ≤ parameterBits) :
    SEAWorkResult.Bounded (Answer p (degree ell)) (budget p parameterBits ell) (compute csharp p ell a b targetA targetB coordinateSum) := by
  apply SEAWorkResult.bind_bounded (fun _ : Unit => (SEAKernelHeaderWork.compute csharp p ell).accepted=true) (Answer p (degree ell))
    _ _ _ _ (header_bounded csharp p ell)
  intro _ accepted
  have conditions := (SEAKernelHeaderWork.accepted_iff csharp p ell).mp accepted
  have positive := SEACoefficientIndices.degree_positive ell conditions.2.1
  have level : degree ell ≤ ell := by unfold degree SEACoefficientIndices.degree; omega
  exact body_bounded csharp p parameterBits ell (degree ell) positive level a b targetA targetB coordinateSum ha hb hA hB hs

theorem complete_cost (csharp : Bool) (p parameterBits ell : Nat) [Fact (Nat.Prime p)]
    (a b targetA targetB coordinateSum : Int)
    (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits)
    (hA : targetA.natAbs.size ≤ parameterBits) (hB : targetB.natAbs.size ≤ parameterBits)
    (hs : coordinateSum.natAbs.size ≤ parameterBits) :
    (compute csharp p ell a b targetA targetB coordinateSum).work ≤ budget p parameterBits ell :=
  (complete_bounded csharp p parameterBits ell a b targetA targetB coordinateSum ha hb hA hB hs).1

end Cryptopals.SEAKernelConstructionPrograms
