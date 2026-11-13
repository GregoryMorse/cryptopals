import SEACrtSingletonWork

set_option autoImplicit false
set_option Elab.async false

/-! The literal retained-modulus product loop executed before either
resolve return. Every raw product and rejected guard prefix is paid. -/
namespace Cryptopals.SEARestrictionProductWork

open SEAControllerFallback SchoofCrtStepWork SEAControllerPrimePartition59

structure Report where
  value : Nat
  work : Nat

def run : List Observation → Nat → Report
  | [], modulus => ⟨modulus, 1⟩
  | item :: rest, modulus =>
      let later := run rest (modulus*item.ell.toNat)
      ⟨later.value, charge modulus item.ell.toNat+later.work+4⟩

def integerValue : List Observation → Int → Int
  | [], modulus => modulus
  | item :: rest, modulus => integerValue rest (modulus*item.ell)

def ellBits : List Observation → Nat
  | [] => 0
  | item :: rest => item.ell.toNat.size+ellBits rest

theorem returned_value (observations : List Observation) (modulus : Nat) :
    (run observations modulus).value=modulus*product observations := by
  induction observations generalizing modulus with
  | nil => simp [run, product]
  | cons item rest ih => simp only [run, ih, product, List.map_cons, List.prod_cons, Nat.mul_assoc]

theorem source_value (observations : List Observation) (modulus : Nat)
    (positive : ∀ item ∈ observations, 0 < item.ell) :
    ((run observations modulus).value : Int)=integerValue observations modulus := by
  induction observations generalizing modulus with
  | nil => rfl
  | cons item rest ih =>
      have later := ih (modulus*item.ell.toNat) (fun item member => positive item (List.mem_cons_of_mem _ member))
      simpa only [run, integerValue, Nat.cast_mul, Int.toNat_of_nonneg (by have := positive item List.mem_cons_self; omega : 0 ≤ item.ell)] using later

theorem returned_width (observations : List Observation) (modulus : Nat) :
    (run observations modulus).value.size ≤ modulus.size+ellBits observations := by
  induction observations generalizing modulus with
  | nil => simp [run, ellBits]
  | cons item rest ih =>
      have product := product_bits modulus item.ell.toNat modulus.size item.ell.toNat.size (Nat.le_refl _) (Nat.le_refl _)
      have later := ih (modulus*item.ell.toNat)
      dsimp only [run, ellBits]
      omega

def rowsBudget (bits count : Nat) : Nat := count*((2*bits+1)^2+4)+1

theorem run_complete_cost (observations : List Observation) (modulus bits : Nat)
    (room : modulus.size+ellBits observations ≤ bits) : (run observations modulus).work ≤ rowsBudget bits observations.length := by
  induction observations generalizing modulus with
  | nil => simp [run, rowsBudget]
  | cons item rest ih =>
      have current := charge_bound (modulus : Int) item.ell.toNat bits
        (by simp only [Int.natAbs_natCast]; dsimp only [ellBits] at room; omega)
        (by simp only [Int.natAbs_natCast]; dsimp only [ellBits] at room; omega)
      have product := product_bits modulus item.ell.toNat modulus.size item.ell.toNat.size (Nat.le_refl _) (Nat.le_refl _)
      have later := ih (modulus*item.ell.toNat) (by dsimp only [ellBits] at room; omega)
      dsimp only [run]
      simp only [rowsBudget, List.length_cons, Nat.add_mul, Nat.one_mul] at later ⊢
      omega

def budget (modulus : Nat) (observations : List Observation) : Nat :=
  rowsBudget (modulus.size+ellBits observations) observations.length

theorem complete_cost (observations : List Observation) (modulus : Nat) :
    (run observations modulus).work ≤ budget modulus observations := run_complete_cost observations modulus _ (Nat.le_refl _)

end Cryptopals.SEARestrictionProductWork
