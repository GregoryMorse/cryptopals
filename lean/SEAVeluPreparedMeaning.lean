import SEAVeluPreparedWork
import SEAVeluIntegerTargetBridge

set_option autoImplicit false
set_option Elab.async false

/-! The actual coefficient reads and row program compute the existing
integer Newton/Vélu target, including degrees one and two. No prepared
coefficient, canonical input or successful check is a caller premise. -/
namespace Cryptopals.SEAVeluPreparedMeaning

open SEAVeluPreparedWork SEAVeluNewtonThree SEAVeluSourceArrayHead
open SEAVeluIntegerTargetBridge SchoofIntBridge

def head (csharp : Bool) (p : Nat) (kernel : List Int) : Head (ZMod p) :=
  ⟨((SEAVeluHeadWork.load csharp false p 1 kernel).value : ZMod p),
    ((SEAVeluHeadWork.load csharp true p 2 kernel).value : ZMod p),
    ((SEAVeluHeadWork.load csharp true p 3 kernel).value : ZMod p)⟩

attribute [local irreducible] SEAVeluHeadWork.load SEAVeluRowPrograms.compute

theorem first_field (csharp : Bool) (p : Nat) (positive : 0<p) (kernel : List Int) :
    ((SEAVeluHeadWork.load csharp false p 1 kernel).value : ZMod p)=
      (kernel.getD (SEAVeluHeadWork.degree kernel-1) 0 : ZMod p) := by
  rw [SEAVeluHeadWork.result_field csharp false p 1 positive kernel,
    ite_eq_right (by intro bad; cases bad.1)]

theorem guarded_field (csharp : Bool) (p offset : Nat) (positive : 0<p) (kernel : List Int) :
    ((SEAVeluHeadWork.load csharp true p offset kernel).value : ZMod p)=
      if offset ≤ SEAVeluHeadWork.degree kernel then (kernel.getD (SEAVeluHeadWork.degree kernel-offset) 0 : ZMod p) else 0 := by
  by_cases present : offset ≤ SEAVeluHeadWork.degree kernel
  · rw [SEAVeluHeadWork.result_field csharp true p offset positive kernel,
      ite_eq_right (by intro bad; omega),ite_eq_left present]
  · rw [SEAVeluHeadWork.result_field csharp true p offset positive kernel,
      ite_eq_left (show true=true ∧ SEAVeluHeadWork.degree kernel<offset from ⟨rfl,by omega⟩),ite_eq_right present]

theorem head_matches (csharp : Bool) (p : Nat) (positive : 0<p) (kernel : List Int) (length : 2 ≤ kernel.length) :
    head csharp p kernel=arrayHead (castCoefficients p kernel) (SEAVeluHeadWork.degree kernel) := by
  have first : 1 ≤ SEAVeluHeadWork.degree kernel := by unfold SEAVeluHeadWork.degree; omega
  simp only [head,arrayHead,← castCoefficients_getD,first_field csharp p positive kernel,
    guarded_field csharp p 2 positive kernel,guarded_field csharp p 3 positive kernel,ite_eq_left first]

theorem returned_field_target (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (kernel : List Int) (length : 2 ≤ kernel.length) (answer : Int × Int × Int)
    (returned : (compute csharp p a b kernel).value=some answer) :
    castTarget p answer=sourceArrayTarget (a : ZMod p) (b : ZMod p) (castCoefficients p kernel) := by
  obtain ⟨values,found,rfl⟩ := returned_witness csharp p a b kernel answer returned
  change (SEAVeluRowPrograms.compute csharp p
    (SEAVeluRowMeaning.frame (SEAVeluHeadWork.load csharp false p 1 kernel).value
      (SEAVeluHeadWork.load csharp true p 2 kernel).value (SEAVeluHeadWork.load csharp true p 3 kernel).value
      a b (SEAVeluHeadWork.degree kernel)) ()).value=some values at found
  have row := SEAVeluRowMeaning.returned_target csharp p _ _ _ a b (SEAVeluHeadWork.degree kernel) values found
  change castTarget p (SEAVeluRowMeaning.target values)=_
  change ((values 30 : ZMod p),(values 44 : ZMod p),(values 7 : ZMod p))=_
  calc
    _ = targetFromHead (a : ZMod p) (b : ZMod p) (SEAVeluHeadWork.degree kernel) (head csharp p kernel) := row
    _ = sourceArrayTarget (a : ZMod p) (b : ZMod p) (castCoefficients p kernel) := by
      rw [head_matches csharp p (Fact.out : Nat.Prime p).pos kernel length,source_array_target_eq_newton,
        castCoefficients_length]
      rfl

theorem integer_target_canonical (p : Nat) (positive : 0<p) (a b : Int) (kernel : List Int) :
    Canonical p (integerTarget p a b kernel) := by
  have nonzero : (p : Int)≠0 := by exact_mod_cast (Nat.ne_of_gt positive)
  have field : (0 : Int)<p := by exact_mod_cast positive
  dsimp only [integerTarget,Canonical]
  exact ⟨⟨Int.emod_nonneg _ nonzero,Int.emod_lt_of_pos _ field⟩,
    ⟨Int.emod_nonneg _ nonzero,Int.emod_lt_of_pos _ field⟩,
    ⟨Int.emod_nonneg _ nonzero,Int.emod_lt_of_pos _ field⟩⟩

theorem returned_integer_target (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (kernel : List Int) (length : 2 ≤ kernel.length) (answer : Int × Int × Int)
    (returned : (compute csharp p a b kernel).value=some answer) : answer=integerTarget p a b kernel := by
  have left := returned_canonical csharp p (Fact.out : Nat.Prime p).pos a b kernel answer returned
  have right := integer_target_canonical p (Fact.out : Nat.Prime p).pos a b kernel
  have same := (returned_field_target csharp p a b kernel length answer returned).trans
    (integer_target_cast p a b kernel).symm
  apply Prod.ext
  · exact SEAElkiesPartialWork.canonical_int_eq p _ _ left.1 right.1 (congrArg Prod.fst same)
  · apply Prod.ext
    · exact SEAElkiesPartialWork.canonical_int_eq p _ _ left.2.1 right.2.1 (congrArg (fun value => value.2.1) same)
    · exact SEAElkiesPartialWork.canonical_int_eq p _ _ left.2.2 right.2.2 (congrArg (fun value => value.2.2) same)

theorem complete_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (kernel : List Int)
    (length : 2 ≤ kernel.length) : (compute csharp p a b kernel).value=some (integerTarget p a b kernel) := by
  obtain ⟨answer,returned⟩ := returns csharp p a b kernel
  rwa [returned_integer_target csharp p a b kernel length answer returned] at returned

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (kernel : List Int) (length : 2 ≤ kernel.length) :
    (compute false p a b kernel).value=(compute true p a b kernel).value := by
  rw [complete_value false p a b kernel length,complete_value true p a b kernel length]

end Cryptopals.SEAVeluPreparedMeaning
