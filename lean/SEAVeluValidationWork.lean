import SEAVeluHeaderWork
import SEAVeluPreparedMeaning

set_option autoImplicit false
set_option Elab.async false

/-! Complete division-free Vélu helper: the actual rejected prefixes and
conditional coefficient reads precede the fresh-register arithmetic.
The bound depends only on the original modulus, coefficient heights,
signed curve-parameter heights and kernel length. -/
namespace Cryptopals.SEAVeluValidationWork

open SEAWorkResult SEAVeluIntegerTargetBridge

def Accepted (p : Nat) (kernel : List Int) : Prop :=
  3<p ∧ 2 ≤ kernel.length ∧ kernel.getD (kernel.length-1) 0%(p : Int)=1

instance (p : Nat) (kernel : List Int) : Decidable (Accepted p kernel) :=
  inferInstanceAs (Decidable (3<p ∧ 2 ≤ kernel.length ∧ kernel.getD (kernel.length-1) 0%(p : Int)=1))

def compute (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) : Result (Int × Int × Int) :=
  bind (SEAVeluHeaderWork.compute csharp p kernel)
    (fun _ => SEAVeluPreparedWork.compute csharp p a b kernel)

def budget (p parameterBits coefficientBits length : Nat) : Nat :=
  SEAVeluHeaderWork.budget p coefficientBits length+
    SEAVeluPreparedWork.budget p parameterBits coefficientBits length+1

attribute [local irreducible] SEAVeluHeaderWork.compute SEAVeluPreparedWork.compute

theorem header_iff (csharp : Bool) (p : Nat) (kernel : List Int) :
    (SEAVeluHeaderWork.compute csharp p kernel).value=some () ↔ Accepted p kernel :=
  SEAVeluHeaderWork.returned_iff_emod csharp p kernel

theorem complete_bounded (csharp : Bool) (p parameterBits coefficientBits : Nat)
    (a b : Int) (ha : a.natAbs.size ≤ parameterBits) (hb : b.natAbs.size ≤ parameterBits)
    (kernel : List Int) (bounded : SEASeriesReductionWork.Bounded kernel coefficientBits) :
    Bounded (SEAVeluPreparedWork.Canonical p) (budget p parameterBits coefficientBits kernel.length)
      (compute csharp p a b kernel) := by
  apply bind_bounded (fun _ : Unit => 3<p ∧ 2 ≤ kernel.length)
  · exact SEAVeluHeaderWork.complete_bounded csharp p coefficientBits kernel bounded
  · intro token valid
    exact SEAVeluPreparedWork.complete_bounded csharp p parameterBits coefficientBits
      (by omega) a b ha hb kernel bounded

theorem returned_header (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) (answer : Int × Int × Int)
    (returned : (compute csharp p a b kernel).value=some answer) : Accepted p kernel := by
  obtain ⟨token,initial,_⟩ := returned_bind (SEAVeluHeaderWork.compute csharp p kernel)
    (fun _ => SEAVeluPreparedWork.compute csharp p a b kernel) answer returned
  cases token
  exact (header_iff csharp p kernel).mp initial

theorem returns_iff (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) :
    (∃ answer, (compute csharp p a b kernel).value=some answer) ↔ Accepted p kernel := by
  constructor
  · rintro ⟨answer,returned⟩
    exact returned_header csharp p a b kernel answer returned
  · intro accepted
    obtain ⟨answer,returned⟩ := SEAVeluPreparedWork.returns csharp p a b kernel
    refine ⟨answer,?_⟩
    rw [compute,bind_success _ _ () ((header_iff csharp p kernel).mpr accepted)]
    exact returned

theorem rejected_prefix (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) (rejected : ¬ Accepted p kernel) :
    compute csharp p a b kernel=⟨none,(SEAVeluHeaderWork.compute csharp p kernel).work+1⟩ := by
  apply bind_failure
  cases found : (SEAVeluHeaderWork.compute csharp p kernel).value with
  | none => rfl
  | some token =>
    cases token
    exact False.elim (rejected ((header_iff csharp p kernel).mp found))

theorem returned_canonical (csharp : Bool) (p : Nat) (a b : Int) (kernel : List Int) (answer : Int × Int × Int)
    (returned : (compute csharp p a b kernel).value=some answer) : SEAVeluPreparedWork.Canonical p answer := by
  obtain ⟨token,initial,last⟩ := returned_bind (SEAVeluHeaderWork.compute csharp p kernel)
    (fun _ => SEAVeluPreparedWork.compute csharp p a b kernel) answer returned
  cases token
  have accepted := (header_iff csharp p kernel).mp initial
  exact SEAVeluPreparedWork.returned_canonical csharp p (by rcases accepted with ⟨h,_,_⟩; omega) a b kernel answer last

theorem returned_integer_target (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (kernel : List Int) (answer : Int × Int × Int)
    (returned : (compute csharp p a b kernel).value=some answer) : answer=integerTarget p a b kernel := by
  obtain ⟨token,initial,last⟩ := returned_bind (SEAVeluHeaderWork.compute csharp p kernel)
    (fun _ => SEAVeluPreparedWork.compute csharp p a b kernel) answer returned
  cases token
  exact SEAVeluPreparedMeaning.returned_integer_target csharp p a b kernel
    ((header_iff csharp p kernel).mp initial).2.1 answer last

theorem complete_value (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (kernel : List Int) :
    (compute csharp p a b kernel).value=if Accepted p kernel then some (integerTarget p a b kernel) else none := by
  by_cases accepted : Accepted p kernel
  · rw [ite_eq_left accepted]
    obtain ⟨answer,returned⟩ := (returns_iff csharp p a b kernel).mpr accepted
    rwa [returned_integer_target csharp p a b kernel answer returned] at returned
  · rw [ite_eq_right accepted,rejected_prefix csharp p a b kernel accepted]

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (kernel : List Int) :
    (compute false p a b kernel).value=(compute true p a b kernel).value := by
  rw [complete_value false p a b kernel,complete_value true p a b kernel]

theorem returned_field_target (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (kernel : List Int) (answer : Int × Int × Int)
    (returned : (compute csharp p a b kernel).value=some answer) :
    castTarget p answer=SEAVeluSourceArrayHead.sourceArrayTarget (a : ZMod p) (b : ZMod p)
      (SchoofIntBridge.castCoefficients p kernel) := by
  rw [returned_integer_target csharp p a b kernel answer returned]
  exact integer_target_cast p a b kernel

end Cryptopals.SEAVeluValidationWork
