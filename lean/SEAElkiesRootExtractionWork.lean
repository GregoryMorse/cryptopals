import SEAElkiesQuadraticRootWork

set_option autoImplicit false
set_option Elab.async false

/-! Source array-length dispatch through complete root extraction. The
linear route performs one signed normalization; the quadratic route pays
the entire bounded square-root and both inverse calls. Unsupported degrees
defer. All costs derive from the original field and an array-width bound. -/
namespace Cryptopals.SEAElkiesRootExtractionWork

open SchoofCrtStepWork SEAFieldScalarWork SEAElkiesRootDiscriminantWork

structure Report where
  value : Option (List Int)
  work : Nat
  squareRootCalls : Nat
  inverseCalls : Nat

def linearRoot (csharp : Bool) (p : Nat) (constant : Int) : Int := normalize csharp p (-constant)

def linearCost (csharp : Bool) (p : Nat) (constant : Int) : Nat :=
  charge constant 0+normalizeCost csharp p (-constant)+charge (linearRoot csharp p constant) 0+6

def linearBudget (p : Nat) : Nat := 2*unitBudget p+normalizeBudget p p.size+6

def headerBudget (width : Nat) : Nat := 2*(2*(width.size+2)+1)^2+4

noncomputable def compute (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (values : List Int) : Report :=
  let first := charge values.length 2
  if values.length=2 then ⟨some [linearRoot csharp p (values.getD 0 0)],
    first+linearCost csharp p (values.getD 0 0)+2,0,0⟩
  else
    let header := first+charge values.length 3
    if values.length=3 then
      let quadratic := SEAElkiesQuadraticRootWork.compute csharp p (values.getD 0 0) (values.getD 1 0)
      ⟨quadratic.value,header+quadratic.work+3,1,quadratic.inverseCalls⟩
    else ⟨none,header+3,0,0⟩

def budget (csharp : Bool) (p width : Nat) : Nat :=
  headerBudget width+linearBudget p+SEAElkiesQuadraticRootWork.budget csharp p+4

theorem linear_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (constant : Int) :
    0≤linearRoot csharp p constant ∧ linearRoot csharp p constant<p := normalize_canonical csharp p positive _

theorem linear_field (csharp : Bool) (p : Nat) (positive : 0<p) (constant : Int) :
    (linearRoot csharp p constant : ZMod p)=-(constant : ZMod p) := by
  rw [linearRoot,normalize_field csharp p positive,Int.cast_neg]

theorem linear_cost (csharp : Bool) (p : Nat) (positive : 0<p) (constant : Int)
    (bounded : constant.natAbs.size≤p.size) : linearCost csharp p constant≤linearBudget p := by
  have first := charge_bound constant 0 (rawBits p) (bounded.trans (by unfold rawBits; omega)) (by simp)
  have rootBits := normalize_bits csharp p positive (-constant)
  have copied := charge_bound (linearRoot csharp p constant) 0 (rawBits p)
    (rootBits.trans (by unfold rawBits; omega)) (by simp)
  have normalized := normalize_complete_cost csharp p p.size positive (-constant) (by simpa only [Int.natAbs_neg] using bounded)
  unfold linearCost linearBudget unitBudget
  omega

attribute [local irreducible] SEAElkiesQuadraticRootWork.compute

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (width : Nat) (values : List Int)
    (length : values.length≤width) (bounded : SEASeriesReductionWork.Bounded values p.size) :
    (compute csharp p values).work≤budget csharp p width := by
  have lengthBits : (values.length : Int).natAbs.size≤width.size+2 := by
    simpa only [Int.natAbs_natCast] using (Nat.size_le_size length).trans (by omega : width.size≤width.size+2)
  have two := charge_bound values.length 2 (width.size+2) lengthBits (by change 2≤width.size+2; omega)
  have three := charge_bound values.length 3 (width.size+2) lengthBits (by change 2≤width.size+2; omega)
  have constant := SEASeriesReductionWork.getD_bits values p.size 0 bounded
  have linear := SEASeriesReductionWork.getD_bits values p.size 1 bounded
  have linearWork := linear_cost csharp p (Fact.out : Nat.Prime p).pos (values.getD 0 0) constant
  have quadratic := SEAElkiesQuadraticRootWork.complete_cost csharp p (values.getD 0 0) (values.getD 1 0) constant linear
  unfold compute
  dsimp only
  split_ifs <;> dsimp only <;> unfold budget headerBudget <;> omega

theorem linear_result (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (values : List Int) (length : values.length=2) :
    compute csharp p values=⟨some [linearRoot csharp p (values.getD 0 0)],
      charge values.length 2+linearCost csharp p (values.getD 0 0)+2,0,0⟩ := by
  simp only [compute,ite_eq_left length]

theorem quadratic_result (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (values : List Int) (length : values.length=3) :
    compute csharp p values=⟨(SEAElkiesQuadraticRootWork.compute csharp p (values.getD 0 0) (values.getD 1 0)).value,
      charge values.length 2+charge values.length 3+
        (SEAElkiesQuadraticRootWork.compute csharp p (values.getD 0 0) (values.getD 1 0)).work+3,
      1,(SEAElkiesQuadraticRootWork.compute csharp p (values.getD 0 0) (values.getD 1 0)).inverseCalls⟩ := by
  simp only [compute,ite_eq_right (by omega : values.length≠2),ite_eq_left length]

theorem unsupported_result (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (values : List Int)
    (notLinear : values.length≠2) (notQuadratic : values.length≠3) :
    compute csharp p values=⟨none,charge values.length 2+charge values.length 3+3,0,0⟩ := by
  simp only [compute,ite_eq_right notLinear,ite_eq_right notQuadratic]

theorem returned_cases (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (values roots : List Int)
    (returned : (compute csharp p values).value=some roots) :
    (values.length=2 ∧ roots=[linearRoot csharp p (values.getD 0 0)]) ∨
      (values.length=3 ∧ (SEAElkiesQuadraticRootWork.compute csharp p (values.getD 0 0) (values.getD 1 0)).value=some roots) := by
  by_cases linear : values.length=2
  · rw [linear_result csharp p values linear] at returned
    exact Or.inl ⟨linear,(Option.some.inj returned).symm⟩
  · by_cases quadratic : values.length=3
    · rw [quadratic_result csharp p values quadratic] at returned
      exact Or.inr ⟨quadratic,returned⟩
    · rw [unsupported_result csharp p values linear quadratic] at returned
      cases returned

theorem call_bounds (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (values : List Int) :
    (compute csharp p values).squareRootCalls≤1 ∧ (compute csharp p values).inverseCalls≤2 := by
  have inverse := SEAElkiesQuadraticRootWork.inverse_calls_bound csharp p (values.getD 0 0) (values.getD 1 0)
  unfold compute
  dsimp only
  split_ifs <;> dsimp only <;> omega

theorem returned_quadratic_two_inverses (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (values roots : List Int)
    (length : values.length=3) (returned : (compute csharp p values).value=some roots) :
    (compute csharp p values).squareRootCalls=1 ∧ (compute csharp p values).inverseCalls=2 := by
  rw [quadratic_result csharp p values length] at returned ⊢
  exact ⟨rfl,SEAElkiesQuadraticRootWork.returned_two_inverse_calls csharp p _ _ roots returned⟩

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (values : List Int) :
    (compute false p values).value=(compute true p values).value := by
  unfold compute
  dsimp only
  split_ifs
  · dsimp only
    rw [linearRoot,linearRoot,normalization_host_agreement p (Fact.out : Nat.Prime p).pos]
  · exact SEAElkiesQuadraticRootWork.host_agreement p _ _
  · rfl

end Cryptopals.SEAElkiesRootExtractionWork
