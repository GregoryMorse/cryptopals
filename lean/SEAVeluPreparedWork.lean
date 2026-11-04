import SEAVeluHeadWork
import SEAVeluRowMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Conditional coefficient reads supply the actual arithmetic input frame.
Its heights and complete work come from the original kernel array and
signed curve parameters. The public shape/monic header is composed later. -/
namespace Cryptopals.SEAVeluPreparedWork

open SEAHeightProgram

structure Prepared where
  env : Environment
  work : Nat

def prepare (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) : Prepared :=
  let first := SEAVeluHeadWork.load csharp false p 1 kernel
  let second := SEAVeluHeadWork.load csharp true p 2 kernel
  let third := SEAVeluHeadWork.load csharp true p 3 kernel
  ⟨SEAVeluRowMeaning.frame first.value second.value third.value a b (SEAVeluHeadWork.degree kernel),
    first.work+second.work+third.work+SchoofCrtStepWork.charge kernel.length 1+10⟩

def frameBits (p parameterBits length : Nat) : Nat := p.size+parameterBits+length.size+3

def preparationBudget (p coefficientBits length : Nat) : Nat :=
  3*SEAVeluHeadWork.budget p coefficientBits length+(2*(length.size+2)+1)^2+10

def compute (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) : SEAWorkResult.Result (Int × Int × Int) :=
  let prepared := prepare csharp p a b kernel
  let done := SEAVeluRowPrograms.compute csharp p prepared.env ()
  ⟨done.value.map SEAVeluRowMeaning.target,prepared.work+done.cost+3⟩

def budget (p parameterBits coefficientBits length : Nat) : Nat :=
  preparationBudget p coefficientBits length+SEAVeluRowPrograms.budget p (frameBits p parameterBits length)+3

def Canonical (p : Nat) (answer : Int × Int × Int) : Prop :=
  (0 ≤ answer.1 ∧ answer.1<p) ∧ (0 ≤ answer.2.1 ∧ answer.2.1<p) ∧ (0 ≤ answer.2.2 ∧ answer.2.2<p)

attribute [local irreducible] SEAVeluHeadWork.load SEAVeluHeadWork.budget
attribute [local irreducible] SEAVeluRowPrograms.compute SEAVeluRowPrograms.budget
attribute [local irreducible] preparationBudget

theorem frame_within (bits : Nat) (c1 c2 c3 a b : Int) (d : Nat)
    (h1 : c1.natAbs.size ≤ bits) (h2 : c2.natAbs.size ≤ bits) (h3 : c3.natAbs.size ≤ bits)
    (ha : a.natAbs.size ≤ bits) (hb : b.natAbs.size ≤ bits) (hd : (d : Int).natAbs.size ≤ bits) :
    Within (fun _ => bits) (SEAVeluRowMeaning.frame c1 c2 c3 a b d) := by
  intro i
  dsimp only [SEAVeluRowMeaning.frame]
  split_ifs <;> simp_all

theorem prepared_within (csharp : Bool) (p parameterBits : Nat) (positive : 0<p)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits) (kernel : List Int) :
    Within (fun _ => frameBits p parameterBits kernel.length) (prepare csharp p a b kernel).env := by
  have first := SEAVeluHeadWork.result_bits csharp false p 1 positive kernel
  have second := SEAVeluHeadWork.result_bits csharp true p 2 positive kernel
  have third := SEAVeluHeadWork.result_bits csharp true p 3 positive kernel
  have degreeBits : (SEAVeluHeadWork.degree kernel : Int).natAbs.size ≤ kernel.length.size := by
    simpa only [Int.natAbs_natCast] using Nat.size_le_size
      (show SEAVeluHeadWork.degree kernel ≤ kernel.length by unfold SEAVeluHeadWork.degree; omega)
  apply frame_within <;> unfold frameBits <;> omega

theorem preparation_cost (csharp : Bool) (p coefficientBits : Nat) (positive : 0<p) (a b : Int)
    (kernel : List Int) (bounded : SEASeriesReductionWork.Bounded kernel coefficientBits) :
    (prepare csharp p a b kernel).work ≤ preparationBudget p coefficientBits kernel.length := by
  have first := SEAVeluHeadWork.complete_cost csharp false p coefficientBits 1 positive (by omega) kernel bounded
  have second := SEAVeluHeadWork.complete_cost csharp true p coefficientBits 2 positive (by omega) kernel bounded
  have third := SEAVeluHeadWork.complete_cost csharp true p coefficientBits 3 positive (by omega) kernel bounded
  have argument := SchoofCrtStepWork.charge_bound kernel.length 1 (kernel.length.size+2)
    (by simp only [Int.natAbs_natCast]; omega) (by change 1 ≤ kernel.length.size+2; omega)
  change (SEAVeluHeadWork.load csharp false p 1 kernel).work+
    (SEAVeluHeadWork.load csharp true p 2 kernel).work+(SEAVeluHeadWork.load csharp true p 3 kernel).work+
    SchoofCrtStepWork.charge kernel.length 1+10 ≤ _
  unfold preparationBudget
  omega

theorem returned_witness (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) (answer : Int × Int × Int)
    (returned : (compute csharp p a b kernel).value=some answer) :
    ∃ values, (SEAVeluRowPrograms.compute csharp p (prepare csharp p a b kernel).env ()).value=some values ∧
      answer=SEAVeluRowMeaning.target values := by
  dsimp only [compute] at returned
  cases found : (SEAVeluRowPrograms.compute csharp p (prepare csharp p a b kernel).env ()).value with
  | none => simp only [found,Option.map_none,reduceCtorEq] at returned
  | some values =>
    simp only [found,Option.map_some,Option.some.injEq] at returned
    exact ⟨values,rfl,returned.symm⟩

theorem returns (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) :
    ∃ answer, (compute csharp p a b kernel).value=some answer := by
  obtain ⟨values,returned⟩ := SEAVeluRowPrograms.returns csharp p (prepare csharp p a b kernel).env
  exact ⟨SEAVeluRowMeaning.target values,by simp only [compute,returned,Option.map_some]⟩

theorem returned_canonical (csharp : Bool) (p : Nat) (positive : 0<p) (a b : Int) (kernel : List Int)
    (answer : Int × Int × Int) (returned : (compute csharp p a b kernel).value=some answer) : Canonical p answer := by
  obtain ⟨values,found,rfl⟩ := returned_witness csharp p a b kernel answer returned
  exact ⟨SEAVeluRowPrograms.returned_canonical csharp p positive _ values found 30 (by simp [SEAVeluRowPrograms.outputs]),
    SEAVeluRowPrograms.returned_canonical csharp p positive _ values found 44 (by simp [SEAVeluRowPrograms.outputs]),
    SEAVeluRowPrograms.returned_canonical csharp p positive _ values found 7 (by simp [SEAVeluRowPrograms.outputs])⟩

theorem complete_bounded (csharp : Bool) (p parameterBits coefficientBits : Nat) (positive : 0<p)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits)
    (kernel : List Int) (bounded : SEASeriesReductionWork.Bounded kernel coefficientBits) :
    SEAWorkResult.Bounded (Canonical p) (budget p parameterBits coefficientBits kernel.length) (compute csharp p a b kernel) := by
  have preparation := preparation_cost csharp p coefficientBits positive a b kernel bounded
  have row := (SEAVeluRowPrograms.complete_bounded csharp p (frameBits p parameterBits kernel.length) positive
    (prepare csharp p a b kernel).env (prepared_within csharp p parameterBits positive a b ha hb kernel)).1 () True.intro
  refine ⟨?_,fun answer returned => returned_canonical csharp p positive a b kernel answer returned⟩
  change (prepare csharp p a b kernel).work+(SEAVeluRowPrograms.compute csharp p (prepare csharp p a b kernel).env ()).cost+3 ≤ _
  unfold budget
  omega

end Cryptopals.SEAVeluPreparedWork
