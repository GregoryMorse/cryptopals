import SEACandidateFilterWork
import SEAControllerResolve59

set_option autoImplicit false
set_option Elab.async false

/-! Actual additional-point loop: stop before filtering zero/one
candidates, otherwise charge the original incoming count and retain all
work, even when the next list is empty. -/
namespace Cryptopals.SEAAdditionalPointScanWork

open AffinePointArithmetic SEAGroupArithmeticWork SchoofCrtStepWork

structure Report where
  values : List Int
  counter : Nat
  work : Nat

def guardCost (count : Nat) : Nat := charge count 1+3
def incrementCost (counter count : Nat) : Nat := charge counter count+3

def run (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat) :
    List (curve (a : ZMod p) (b : ZMod p)).Point → List Int → Nat → Report
  | [], values, counter => ⟨values, counter, 1⟩
  | point :: rest, values, counter =>
      let guard := guardCost values.length
      if values.length ≤ 1 then ⟨values, counter, guard+1⟩ else
        let filtered := SEACandidateFilterWork.run csharp p a b capacity point values
        let later := run csharp p a b capacity rest filtered.values (counter+values.length)
        ⟨later.values, later.counter, guard+incrementCost counter values.length+filtered.work+later.work+5⟩

theorem returned_subset (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter : Nat) :
    ∀ value ∈ (run csharp p a b capacity points values counter).values, value ∈ values := by
  induction points generalizing values counter with
  | nil => exact fun _ member => member
  | cons point rest ih =>
      rw [run]
      dsimp only
      split
      · exact fun _ member => member
      · intro value member
        have filtered := ih _ _ value member
        exact ((SEACandidateFilterWork.returned_membership csharp p a b capacity point values value).mp filtered).1

theorem returned_length (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter : Nat) :
    (run csharp p a b capacity points values counter).values.length ≤ values.length := by
  induction points generalizing values counter with
  | nil => exact Nat.le_refl _
  | cons point rest ih =>
      rw [run]
      dsimp only
      split
      · exact Nat.le_refl _
      · exact (ih _ _).trans (SEACandidateFilterWork.returned_length csharp p a b capacity point values)

theorem returned_nodup (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter : Nat) (unique : values.Nodup) :
    (run csharp p a b capacity points values counter).values.Nodup := by
  induction points generalizing values counter with
  | nil => exact unique
  | cons point rest ih =>
      rw [run]
      dsimp only
      split
      · exact unique
      · exact ih _ _ (SEACandidateFilterWork.returned_nodup csharp p a b capacity point values unique)

theorem returned_widths (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter bits : Nat)
    (widths : ∀ value ∈ values, value.natAbs.size ≤ bits) :
    ∀ value ∈ (run csharp p a b capacity points values counter).values, value.natAbs.size ≤ bits := by
  intro value member
  exact widths value (returned_subset csharp p a b capacity points values counter value member)

theorem retains_actual (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter : Nat) (actual : Int)
    (member : actual ∈ values) (orders : ∀ point ∈ points, ((p : Int)+1-actual) • point=0) :
    actual ∈ (run csharp p a b capacity points values counter).values := by
  induction points generalizing values counter with
  | nil => exact member
  | cons point rest ih =>
      rw [run]
      dsimp only
      split
      · exact member
      · exact ih _ _ (SEACandidateFilterWork.retains_actual csharp p a b capacity point values actual member (orders point List.mem_cons_self))
          (fun point member => orders point (List.mem_cons_of_mem _ member))

theorem counter_bounds (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter : Nat) (fits : values.length ≤ capacity) :
    counter ≤ (run csharp p a b capacity points values counter).counter ∧
      (run csharp p a b capacity points values counter).counter ≤ counter+points.length*capacity := by
  induction points generalizing values counter with
  | nil => simp [run]
  | cons point rest ih =>
      have length := SEACandidateFilterWork.returned_length csharp p a b capacity point values
      rw [run]
      dsimp only
      split
      · simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
        constructor <;> omega
      · have later := ih _ (counter+values.length) (length.trans fits)
        dsimp only
        simp only [List.length_cons, Nat.add_mul, Nat.one_mul]
        omega

def overhead (capacity maximum : Nat) : Nat := 2*(2*(maximum.size+capacity.size+2)+1)^2+11

theorem administration_cost (capacity maximum counter count : Nat) (fits : count ≤ capacity) (bounded : counter ≤ maximum) :
    guardCost count+incrementCost counter count+5 ≤ overhead capacity maximum := by
  let bits := maximum.size+capacity.size+2
  have countBits : (count : Int).natAbs.size ≤ bits := by
    simp only [Int.natAbs_natCast]
    have := Nat.size_le_size fits
    dsimp only [bits]
    omega
  have counterBits : (counter : Int).natAbs.size ≤ bits := by
    simp only [Int.natAbs_natCast]
    have := Nat.size_le_size bounded
    dsimp only [bits]
    omega
  have oneBits : (1 : Int).natAbs.size ≤ bits := by change 1 ≤ bits; dsimp only [bits]; omega
  have guarded := charge_bound (count : Int) 1 bits countBits oneBits
  have advanced := charge_bound (counter : Int) count bits counterBits countBits
  dsimp only [guardCost, incrementCost, overhead]
  dsimp only [bits] at guarded advanced
  omega

def budget (p bits capacity maximum count : Nat) : Nat :=
  count*(SEACandidateFilterWork.budget p bits capacity capacity+overhead capacity maximum)+1

theorem complete_cost (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity maximum : Nat)
    (aCanonical : 0 ≤ a ∧ a < p) (bCanonical : 0 ≤ b ∧ b < p)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter bits : Nat)
    (fits : values.length ≤ capacity) (room : counter+points.length*capacity ≤ maximum)
    (widths : ∀ value ∈ values, value.natAbs.size ≤ bits) :
    (run csharp p a b capacity points values counter).work ≤ budget p bits capacity maximum points.length := by
  induction points generalizing values counter with
  | nil => simp [run, budget]
  | cons point rest ih =>
      have admin := administration_cost capacity maximum counter values.length fits (by omega)
      rw [run]
      dsimp only
      split
      · simp only [budget, List.length_cons, Nat.add_mul, Nat.one_mul]
        omega
      · have filtered := SEACandidateFilterWork.complete_cost csharp p a b capacity aCanonical bCanonical point values bits widths
        have filteredBound : SEACandidateFilterWork.budget p bits capacity values.length ≤ SEACandidateFilterWork.budget p bits capacity capacity := by
          unfold SEACandidateFilterWork.budget
          exact Nat.add_le_add_right (Nat.mul_le_mul_right _ fits) 1
        have length := SEACandidateFilterWork.returned_length csharp p a b capacity point values
        have later := ih _ (counter+values.length) (length.trans fits)
          (by simp only [List.length_cons, Nat.add_mul, Nat.one_mul] at room; omega)
          (SEACandidateFilterWork.returned_widths csharp p a b capacity point values bits widths)
        have filterPrice := filtered.trans filteredBound
        dsimp only
        simp only [budget, List.length_cons, Nat.add_mul, Nat.one_mul] at later ⊢
        omega

theorem host_agreement (p : Nat) [Fact (Nat.Prime p)] (a b : Int) (capacity : Nat)
    (points : List (curve (a : ZMod p) (b : ZMod p)).Point) (values : List Int) (counter : Nat) :
    ((run false p a b capacity points values counter).values, (run false p a b capacity points values counter).counter) =
      ((run true p a b capacity points values counter).values, (run true p a b capacity points values counter).counter) := by
  induction points generalizing values counter with
  | nil => rfl
  | cons point rest ih =>
      simp only [run]
      split
      · rfl
      · have same := (SEACandidateFilterWork.host_agreement p a b capacity point values).1
        rw [same]
        exact ih _ _

end Cryptopals.SEAAdditionalPointScanWork
