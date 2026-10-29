import SEATonelliHalvingWork

set_option autoImplicit false

/-! Manual bit-length calculation and the classic C# caller's checked
counter boundary. The host library bit-length call is a reference route;
the mathematical work route uses repeated division by two. Rejected
conversions retain the complete bit-length work. -/
namespace Cryptopals.SEANativeRootCounterWork

open SchoofCrtStepWork SEATonelliHalvingWork

structure LengthReport where
  value : Nat
  work : Nat

def length (n : Nat) : LengthReport :=
  if zero : n=0 then ⟨0,charge n 0+1⟩ else
    let later := length (n/2)
    ⟨later.value+1,later.work+charge n 0+charge n 2+charge later.value 1+n.size+5⟩
termination_by n
decreasing_by exact Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide)

theorem length_value (n : Nat) : (length n).value=n.size := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
    by_cases zero : n=0
    · subst n; simp only [length,↓reduceDIte,Nat.size_zero]
    · rw [length,dite_eq_right zero]
      dsimp only
      rw [ih (n/2) (Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide))]
      exact (SchoofBinaryPowerWork.size_half n zero).symm

def rowBudget (bits : Nat) : Nat := 3*(2*bits+1)^2+bits+5

theorem complete_length_cost (n bits : Nat) (large : 2 ≤ bits) (bounded : n.size ≤ bits) :
    (length n).work ≤ (n.size+1)*rowBudget bits := by
  induction n using Nat.strong_induction_on with
  | h n ih =>
    by_cases zero : n=0
    · subst n
      simp only [length,↓reduceDIte,Nat.size_zero,Nat.zero_add,Nat.one_mul]
      unfold charge rowBudget
      norm_num
    · have smaller := Nat.div_lt_self (Nat.pos_of_ne_zero zero) (by decide : 1 < 2)
      have halfBits := (Nat.size_le_size (Nat.div_le_self n 2)).trans bounded
      have later := ih (n/2) smaller halfBits
      have size := SchoofBinaryPowerWork.size_half n zero
      have hn : (n : Int).natAbs.size ≤ bits := by simpa only [Int.natAbs_natCast] using bounded
      have hc : ((length (n/2)).value : Int).natAbs.size ≤ bits := by
        simpa only [Int.natAbs_natCast,length_value] using (size_le_value (n/2).size).trans halfBits
      have h0 : (0 : Int).natAbs.size ≤ bits := by simp
      have h1 : (1 : Int).natAbs.size ≤ bits := by change 1 ≤ bits; omega
      have h2 : (2 : Int).natAbs.size ≤ bits := by change 2 ≤ bits; exact large
      have a := charge_bound n 0 bits hn h0
      have b := charge_bound n 2 bits hn h2
      have c := charge_bound (length (n/2)).value 1 bits hc h1
      rw [length,dite_eq_right zero]
      dsimp only
      rw [size]
      simp only [Nat.add_mul,Nat.one_mul] at later ⊢
      unfold rowBudget at *
      omega

def counterMaximum : Nat := 2147483647

def Allowed (csharp : Bool) (p : Nat) : Prop := csharp=false ∨ p.size ≤ counterMaximum

instance (csharp : Bool) (p : Nat) : Decidable (Allowed csharp p) := inferInstanceAs (Decidable (_ ∨ _))

structure Report where
  value : Option Nat
  work : Nat

def prepare (csharp : Bool) (p : Nat) : Report :=
  let measured := length p
  if csharp then
    ⟨if measured.value ≤ counterMaximum then some measured.value else none,
      measured.work+charge measured.value counterMaximum+2⟩
  else ⟨some measured.value,measured.work+1⟩

def budget (p : Nat) : Nat := (p.size+1)*rowBudget p.size+(p.size+31+1)^2+3

theorem complete_cost (csharp : Bool) (p : Nat) (large : 2 ≤ p.size) :
    (prepare csharp p).work ≤ budget p := by
  have computation := complete_length_cost p p.size large (Nat.le_refl _)
  have counterBits : ((length p).value : Int).natAbs.size ≤ p.size := by
    simpa only [Int.natAbs_natCast,length_value] using size_le_value p.size
  have maximumBits : (counterMaximum : Int).natAbs.size ≤ 31 := by decide
  have conversion := SchoofSubtractionRowWork.charge_of_sizes (length p).value counterMaximum p.size 31 counterBits maximumBits
  change charge (length p).value counterMaximum ≤ (p.size+31+1)^2 at conversion
  unfold prepare budget
  cases csharp <;> dsimp only <;> split_ifs <;> dsimp only <;> omega

theorem returned_iff (csharp : Bool) (p count : Nat) :
    (prepare csharp p).value=some count ↔ Allowed csharp p ∧ count=p.size := by
  cases csharp <;> simp [prepare,Allowed,length_value,eq_comm]

theorem rejected_iff (csharp : Bool) (p : Nat) :
    (prepare csharp p).value=none ↔ csharp=true ∧ counterMaximum < p.size := by
  cases csharp <;> simp [prepare,length_value]

theorem accepted_native_ranges (p : Nat) (allowed : Allowed true p)
    (exponent index attempted limit : Nat) (he : exponent ≤ p.size) (hi : index < exponent)
    (ha : attempted < limit) (hl : limit ≤ p.size) :
    exponent ≤ counterMaximum ∧ index+1 ≤ counterMaximum ∧ attempted+1 ≤ counterMaximum ∧
      (0 : Int) ≤ (exponent : Int)-index-1 ∧ (exponent : Int)-index-1 ≤ counterMaximum := by
  have bound : p.size ≤ counterMaximum := by simpa only [Allowed,Bool.true_eq_false,false_or] using allowed
  omega

theorem maximum_boundary : counterMaximum+1=2147483648 ∧ counterMaximum < counterMaximum+1 := by decide

end Cryptopals.SEANativeRootCounterWork
