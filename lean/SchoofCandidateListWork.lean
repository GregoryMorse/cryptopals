import Mathlib.Data.Nat.Size
import Mathlib.Tactic

set_option autoImplicit false

/-! Manual candidate accumulation, reversal and the exact unique-match
guard. In particular a match is stored before the next point addition;
its work cannot disappear if that addition later requests a split. -/
namespace Cryptopals.SchoofCandidateListWork

def reverseValue : List Nat → List Nat → List Nat
  | [], acc => acc
  | value::rest, acc => reverseValue rest (value::acc)

def reverseFee : List Nat → Nat
  | [] => 2
  | value::rest => Nat.size value+4+reverseFee rest

theorem reverse_value (values acc : List Nat) :
    reverseValue values acc=values.reverse++acc := by
  induction values generalizing acc with
  | nil => rfl
  | cons value rest ih => simp only [reverseValue,ih,List.reverse_cons,List.append_assoc,List.singleton_append]

theorem reverse_fee_bound (limit : Nat) (values : List Nat)
    (bounded : ∀ value∈values, value<limit) :
    reverseFee values≤2+values.length*(Nat.size limit+4) := by
  induction values with
  | nil => simp only [reverseFee,List.length_nil,Nat.zero_mul,Nat.add_zero,le_refl]
  | cons value rest ih =>
      have head : value<limit := bounded value (by simp)
      have tail := ih (fun entry member => bounded entry (by simp only [List.mem_cons]; exact Or.inr member))
      have size := Nat.size_le_size (Nat.le_of_lt head)
      simp only [reverseFee,List.length_cons]
      nlinarith

def remember (flag : Bool) (index : Nat) (saved : List Nat) : List Nat :=
  if flag then index::saved else saved

def rememberFee (flag : Bool) (index : Nat) : Nat :=
  if flag then Nat.size index+4 else 2

theorem remember_fee_bound (flag : Bool) (index limit : Nat) (inside : index<limit) :
    rememberFee flag index≤Nat.size limit+4 := by
  have size := Nat.size_le_size (Nat.le_of_lt inside)
  cases flag <;> simp only [rememberFee,Bool.false_eq_true,↓reduceIte] <;> omega

theorem remember_invariant (flag : Bool) (index remaining limit : Nat) (saved : List Nat)
    (room : saved.length+(remaining+1)≤limit) (indices : index+(remaining+1)≤limit)
    (bounded : ∀ entry∈saved, entry<limit) :
    (remember flag index saved).length+remaining≤limit ∧
      (∀ entry∈remember flag index saved, entry<limit) := by
  cases flag with
  | false => simpa only [remember,Bool.false_eq_true,↓reduceIte] using
      And.intro (show saved.length+remaining≤limit by omega) bounded
  | true =>
      simp only [remember,↓reduceIte,List.length_cons,List.mem_cons]
      refine ⟨by omega,?_⟩
      intro entry member
      rcases member with same|member
      · subst entry; omega
      · exact bounded entry member

theorem remember_reverse (flag : Bool) (index : Nat) (saved : List Nat) :
    (remember flag index saved).reverse=saved.reverse++(if flag then [index] else []) := by
  cases flag <;> simp only [remember,Bool.false_eq_true,↓reduceIte,List.reverse_cons,List.append_nil]

inductive Selection where
  | missing
  | unique (value : Nat)
  | ambiguous (first second : Nat) (rest : List Nat)
  deriving DecidableEq

def select : List Nat → Selection
  | [] => .missing
  | [value] => .unique value
  | first::second::rest => .ambiguous first second rest

theorem select_unique_iff (values : List Nat) (value : Nat) :
    select values=.unique value ↔ values=[value] := by
  cases values with
  | nil => simp only [select,reduceCtorEq]
  | cons first rest =>
      cases rest <;> simp only [select,reduceCtorEq,List.cons.injEq,Selection.unique.injEq,
        and_true,and_false]

theorem select_rejected_iff (values : List Nat) :
    (∀ value, select values≠.unique value) ↔ values.length≠1 := by
  simp only [ne_eq,select_unique_iff]
  cases values with
  | nil => simp
  | cons first rest => cases rest <;> simp

end Cryptopals.SchoofCandidateListWork
