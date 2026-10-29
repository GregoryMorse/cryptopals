import SchoofCrtStepWork

set_option autoImplicit false
set_option Elab.async false

/-! Container events for the ODE helper, separate from arithmetic rows.
Prices count buffer slots read/written plus a dispatch. They cover Python's
initial concatenation for each buffer and BOTH copies in [0,*unit[2:]],
and C#'s three allocations, two initial writes and Array.Copy. Arithmetic
on lengths is charged separately. This is an abstract source-operation
price, not a statement about allocator or wall-clock behaviour. -/
namespace Cryptopals.SEACoefficientBufferWork

open SchoofCrtStepWork

inductive Event where
  | fill (count : Nat)
  | copy (count : Nat)
  | write

def price : Event → Nat
  | .fill count => count+1
  | .copy count => 2*count+1
  | .write => 1

def events (csharp : Bool) (precision : Nat) : List Event :=
  if csharp then
    [.fill (precision+2),.fill (precision+2),.write,.write,.fill (precision+1),.copy precision]
  else
    [.fill 2,.fill precision,.copy (precision+2),
     .fill 2,.fill precision,.copy (precision+2),
     .copy precision,.fill 1,.copy precision]

def slots (csharp : Bool) (precision : Nat) : Nat := ((events csharp precision).map price).sum

def arithmetic (precision : Nat) : Nat :=
  3*charge precision 2+charge precision 1+16

def work (csharp : Bool) (precision : Nat) : Nat := slots csharp precision+arithmetic precision

def budget (precision : Nat) : Nat :=
  10*precision+22+4*(2*(precision.size+2)+1)^2+16

theorem csharp_slots (precision : Nat) : slots true precision=5*precision+11 := by
  simp [slots,events,price]
  omega

theorem python_slots (precision : Nat) : slots false precision=10*precision+22 := by
  simp [slots,events,price]
  omega

theorem common_slots_bound (csharp : Bool) (precision : Nat) :
    slots csharp precision ≤ 10*precision+22 := by
  cases csharp
  · rw [python_slots]
  · rw [csharp_slots]; omega

theorem complete_cost (csharp : Bool) (precision : Nat) : work csharp precision ≤ budget precision := by
  have container := common_slots_bound csharp precision
  have one := charge_bound precision 1 (precision.size+2)
    (by simp only [Int.natAbs_natCast]; omega) (by change 1 ≤ precision.size+2; omega)
  have two := charge_bound precision 2 (precision.size+2)
    (by simp only [Int.natAbs_natCast]; omega) (by change 2 ≤ precision.size+2; omega)
  unfold work arithmetic budget
  omega

theorem event_count (csharp : Bool) (precision : Nat) :
    (events csharp precision).length=if csharp then 6 else 9 := by
  cases csharp <;> rfl

end Cryptopals.SEACoefficientBufferWork
