import SEACrtStepWork
import SEAControllerSingletonState59

set_option autoImplicit false
set_option Elab.async false

/-! One source pass over observations, not a supplied singleton transcript.
Each singleton computes its manual inverse; other observations are appended
in their original order. Aborted inversions retain every preceding fee. -/
namespace Cryptopals.SEACrtSingletonWork

open SchoofCrtStepWork SEAControllerFallback SEAControllerExactCompletion
open SEAControllerSingletonState59 SEAControllerPrimePartition59

structure Report where
  result : Option (SEACrtStepWork.State × List Observation)
  work : Nat

def controlCost (item : Observation) : Nat :=
  charge item.candidates.length 1 + item.candidates.length + 4

def run : List Observation → Bool → Int → Nat → List Observation → Report
  | [], _, trace, modulus, remaining => ⟨some ((trace, modulus), remaining), 1⟩
  | item :: rest, csharp, trace, modulus, remaining =>
      let paid := controlCost item
      if item.candidates.length = 1 then
        let checked := SEACrtStepWork.compute csharp trace modulus item.ell.toNat (chosen item)
        match checked.result with
        | none => ⟨none, paid + checked.work + 2⟩
        | some next =>
            let later := run rest csharp next.1 next.2 remaining
            ⟨later.result, paid + checked.work + later.work + 3⟩
      else
        let later := run rest csharp trace modulus (remaining ++ [item])
        ⟨later.result, paid + remaining.length + 1 + later.work + 3⟩

def rowBits (bits : Nat) (item : Observation) : Nat :=
  bits + item.ell.toNat.size + (chosen item).natAbs.size + 2

def rowsBudget : List Observation → Nat → Nat → Nat
  | [], _, _ => 1
  | item :: rest, bits, copyLimit =>
      controlCost item +
        if item.candidates.length = 1 then
          SEACrtStepWork.budget item.ell.toNat (rowBits bits item) +
            rowsBudget rest (bits + item.ell.toNat.size) copyLimit + 5
        else copyLimit + 1 + rowsBudget rest bits copyLimit + 3

def compute (csharp : Bool) (observations : List Observation) : Report := run observations csharp 0 1 []
def budget (observations : List Observation) : Nat := rowsBudget observations 1 observations.length

theorem run_complete_cost (observations : List Observation) (csharp : Bool)
    (trace : Int) (modulus : Nat) (remaining : List Observation) (bits copyLimit : Nat)
    (canonical : 0 ≤ trace ∧ trace < modulus) (modulusBits : modulus.size ≤ bits)
    (capacity : remaining.length + observations.length ≤ copyLimit) :
    (run observations csharp trace modulus remaining).work ≤ rowsBudget observations bits copyLimit := by
  induction observations generalizing trace modulus remaining bits with
  | nil => rfl
  | cons item rest ih =>
      have traceBits := canonical_bits trace modulus bits canonical modulusBits
      have step := SEACrtStepWork.complete_cost csharp trace modulus item.ell.toNat (chosen item)
        (by omega) (rowBits bits item)
        (by unfold rowBits; omega) (by unfold rowBits; omega)
        (by unfold rowBits; omega) (by unfold rowBits; omega)
      unfold run
      dsimp only
      split
      · rename_i singleton
        split
        · simp only [rowsBudget, singleton, ite_true]
          omega
        · rename_i next returned
          have state := SEACrtStepWork.returned_canonical csharp trace modulus item.ell.toNat (chosen item)
            (by omega) next returned
          have productBits := product_bits modulus item.ell.toNat bits item.ell.toNat.size modulusBits (Nat.le_refl _)
          have nextBits : next.2.size ≤ bits + item.ell.toNat.size := by rw [state.1]; exact productBits
          have later := ih next.1 next.2 remaining (bits + item.ell.toNat.size) state.2 nextBits
            (by simp only [List.length_cons] at capacity; omega)
          simp only [rowsBudget, singleton, ite_true]
          omega
      · rename_i multiple
        have later := ih trace modulus (remaining ++ [item]) bits canonical modulusBits
          (by simp only [List.length_append, List.length_cons, List.length_nil] at capacity ⊢; omega)
        simp only [rowsBudget, multiple, ite_false]
        simp only [List.length_cons] at capacity
        omega

theorem complete_cost (csharp : Bool) (observations : List Observation) :
    (compute csharp observations).work ≤ budget observations := by
  exact run_complete_cost observations csharp 0 1 [] 1 observations.length
    (by omega) (by decide) (by simp)

theorem run_ready_result (observations : List Observation) (csharp : Bool)
    (trace : Int) (modulus : Nat) (remaining : List Observation)
    (modulusPositive : 0 < modulus) (ready : PrimeReady observations modulus) :
    (run observations csharp trace modulus remaining).result =
      some (foldSingles (singles observations) trace modulus, remaining ++ restrictions observations) := by
  induction observations generalizing trace modulus remaining with
  | nil => simp [run, singles, restrictions, foldSingles]
  | cons item rest ih =>
      obtain ⟨ellPositive, ellPrime, coprime, tail⟩ := ready
      have cast : (item.ell.toNat : Int) = item.ell := Int.toNat_of_nonneg (by omega)
      by_cases singleton : item.candidates.length = 1
      · have checkedRaw := SEACrtStepWork.ready_result csharp trace modulus item.ell.toNat (chosen item)
          ellPrime.one_lt modulusPositive coprime
        have checked : (SEACrtStepWork.compute csharp trace modulus item.ell.toNat (chosen item)).result =
            some (SchoofTraceCRT.crtStep trace modulus item.ell (chosen item)
              (SEAControllerCompositeInverse59.inverse modulus item.ell), modulus * item.ell.toNat) := by
          simpa only [cast] using checkedRaw
        rw [run]
        simp only [singleton, ite_true, checked]
        have later := ih (SchoofTraceCRT.crtStep trace modulus item.ell (chosen item)
          (SEAControllerCompositeInverse59.inverse modulus item.ell))
          (modulus * item.ell.toNat) remaining (Nat.mul_pos modulusPositive (by omega)) tail
        simpa [singles, restrictions, singleton, foldSingles] using later
      · have weakened := ready_weaken rest (modulus * item.ell.toNat) modulus (dvd_mul_right _ _) tail
        have later := ih trace modulus (remaining ++ [item]) modulusPositive weakened
        rw [run]
        simp only [singleton, ite_false]
        simpa [singles, restrictions, singleton, List.append_assoc] using later

theorem source_result (csharp : Bool) (observations : List Observation) (ready : PrimeReady observations 1) :
    (compute csharp observations).result = some (singleState observations, restrictions observations) := by
  simpa only [compute, singleState, List.nil_append] using
    run_ready_result observations csharp 0 1 [] (by decide) ready

theorem actual_trace (csharp : Bool) (observations : List Observation) (actual : Int)
    (ready : PrimeReady observations 1) (retains : ∀ item ∈ observations, Retains actual item) :
    (compute csharp observations).result =
      some ((actual % (product (singles observations) : Nat), product (singles observations)), restrictions observations) := by
  have state := single_state_correct actual observations ready retains
  have stateEq : singleState observations =
      (actual % (product (singles observations) : Nat), product (singles observations)) :=
    Prod.ext (by rw [← state.2.1, state.1]) state.1
  simpa only [stateEq] using source_result csharp observations ready

theorem host_agreement (observations : List Observation) (ready : PrimeReady observations 1) :
    (compute false observations).result = (compute true observations).result := by
  rw [source_result false observations ready, source_result true observations ready]

end Cryptopals.SEACrtSingletonWork
