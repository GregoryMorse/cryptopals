import SEACoefficientCheckedWork
import SEAKernelNormalizeWork
import SEAElkiesHostTargetCells

set_option autoImplicit false
set_option Elab.async false

/-! The actual checked coefficient calls supplying the kernel constructor.
Shape, canonical representatives and formal host-curve coefficients are
derived from their returned results. The complete price has only original
input parameters; no measured intermediate height is supplied. -/
namespace Cryptopals.SEAKernelCoefficientInputs

def compute (csharp : Bool) (p degree : Nat) (a b : Int) : SEAWorkResult.Result (List Int) :=
  let done := SEACoefficientCheckedWork.compute csharp csharp p (degree-1) a b
  ⟨done.value,done.work+SchoofCrtStepWork.charge degree 1+2⟩

def budget (p parameterBits degree : Nat) : Nat :=
  SEACoefficientCheckedWork.budget p parameterBits (degree-1)+SEAKernelSeriesPrograms.counterBudget degree+2

def Valid (p degree : Nat) (values : List Int) : Prop :=
  values.length=degree ∧ SEAKernelNormalizeWork.Canonical p values

attribute [local irreducible] SEACoefficientCheckedWork.compute SEACoefficientDirectLoopWork.compute
attribute [local irreducible] SEACoefficientCheckedWork.budget

theorem returned_length (csharp : Bool) (p degree : Nat) (positive : 1 ≤ degree) (a b : Int) (values : List Int)
    (returned : (compute csharp p degree a b).value=some values) : values.length=degree := by
  obtain ⟨cells,_,rfl⟩ := SEACoefficientCheckedWork.returned_witness csharp csharp p (degree-1) a b values returned
  rw [SEACoefficientDirectStructure.values_length]
  omega

theorem returned_canonical (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)] (a b : Int) (values : List Int)
    (returned : (compute csharp p degree a b).value=some values) : SEAKernelNormalizeWork.Canonical p values := by
  obtain ⟨cells,found,rfl⟩ := SEACoefficientCheckedWork.returned_witness csharp csharp p (degree-1) a b values returned
  intro value member
  obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
  exact SEACoefficientDirectLoopWork.returned_canonical csharp p (a.natAbs.size+b.natAbs.size) (degree-1)
    (Fact.out : Nat.Prime p).pos a b (by omega) (by omega) cells found i

theorem returned_cells_canonical (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)] (a b : Int) (values : List Int)
    (returned : (compute csharp p degree a b).value=some values) :
    SEAKernelSeriesPrograms.Canonical p (fun i => values.getD i 0) :=
  SEAKernelNormalizeWork.canonical_getD p (Fact.out : Nat.Prime p).pos values (returned_canonical csharp p degree a b values returned)

theorem complete_bounded (csharp : Bool) (p parameterBits degree : Nat) [Fact (Nat.Prime p)] (positive : 1 ≤ degree)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) :
    SEAWorkResult.Bounded (Valid p degree) (budget p parameterBits degree) (compute csharp p degree a b) := by
  have body := SEACoefficientCheckedWork.complete_cost csharp csharp p parameterBits (degree-1) a b ha hb
  have argument := SEAKernelSeriesPrograms.advance_cost degree degree (Nat.le_refl _)
  refine ⟨?_,?_⟩
  · change (SEACoefficientCheckedWork.compute csharp csharp p (degree-1) a b).work+SchoofCrtStepWork.charge degree 1+2 ≤ _
    unfold budget
    omega
  intro values returned
  exact ⟨returned_length csharp p degree positive a b values returned,returned_canonical csharp p degree a b values returned⟩

theorem returned_host_coefficient (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)]
    (positive : 1 ≤ degree) (bound : 2*degree+1<p) (a b : Int) (values : List Int)
    (returned : (compute csharp p degree a b).value=some values) (k : Nat) (within : k<degree) :
    (values.getD k 0 : ZMod p)=SEAElkiesHostTargetCells.hostCurveCoefficient (a : ZMod p) (b : ZMod p) degree k := by
  rw [SEACoefficientCheckedWork.returned_coefficient csharp csharp p (degree-1) a b values returned k (by omega)]
  exact SEAWeierstrassConvolution59.prime_extension_direct_and_ode p degree bound (by omega)
    (a : ZMod p) (b : ZMod p) k within

theorem return_iff_characteristic (csharp : Bool) (p degree : Nat) [Fact (Nat.Prime p)]
    (field : 3<p) (positive : 1 ≤ degree) (a b : Int) :
    (∃ values, (compute csharp p degree a b).value=some values) ↔ 2*degree+1<p := by
  rw [compute,SEACoefficientCheckedWork.return_iff_characteristic csharp csharp p (degree-1) field a b]
  have index : 2*(degree-1)+3=2*degree+1 := by omega
  rw [index]

end Cryptopals.SEAKernelCoefficientInputs
