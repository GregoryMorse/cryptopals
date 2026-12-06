import RSA61Power256Work

set_option autoImplicit false
set_option Elab.async false
set_option exponentiation.threshold 1024

/-! Fixed RSA power calls in the two Challenge61 `solve` runs and the final
top-level copied-signature check. Each solve signs under Alice's original
modulus, verifies that signature, then checks the copied signature under
the replacement modulus. The final predicate repeats the replacement
verification once. Efficient library `pow` is a reference alternative;
this bounds the manual square-and-multiply route. -/
namespace Cryptopals.ConcreteRSA61TopPowerWork

open Cryptopals.RSA61PowerBitWork
open Cryptopals.RSA61Power256Work

abbrev p : Nat := 256506591665354626269327547665898509323
abbrev q : Nat := 282840698749570181558994025078942162439
abbrev message : Nat := 550901829308655243018962463833083997855370562535
abbrev signature : Nat :=
  11118067146162198301837124888637374440239103184733190444552053483998549863705
abbrev exponent : Nat :=
  34038530502615220067101274431119002627959477714949081200026548804681257521443

abbrev aliceP : Nat := 252919978488117916147778994275562072491
abbrev aliceQ : Nat := 212353757101997844028225694411779588517
abbrev originalN : Nat := aliceP * aliceQ
abbrev originalPhi : Nat := (aliceP - 1) * (aliceQ - 1)
abbrev originalPrivate : Nat :=
  35805671785405541246963390485588550527314102793880869604138551856365575683227

theorem original_private_inverse :
    3 * originalPrivate % originalPhi = 1 := by
  decide +kernel

theorem fixed_input_bounds :
    0 < originalN ∧ originalN < 2 ^ 256 ∧
    0 < p * q ∧ p * q < 2 ^ 256 ∧
    message < 2 ^ 512 ∧ signature < 2 ^ 512 ∧
    originalPrivate < 2 ^ 256 ∧ exponent < 2 ^ 256 := by
  decide +kernel

def sourceCalls : List (Nat × Nat × Nat) :=
  [(message, originalPrivate, originalN),
   (signature, 3, originalN),
   (signature, exponent, p * q),
   (message, originalPrivate, originalN),
   (signature, 3, originalN),
   (signature, exponent, p * q),
   (signature, exponent, p * q)]

def admittedCall (call : Nat × Nat × Nat) : Prop :=
  0 < call.2.2 ∧ call.1 < 2 ^ 512 ∧
    call.2.1 < 2 ^ 256 ∧ call.2.2 < 2 ^ 256

def callCost (call : Nat × Nat × Nat) : Nat :=
  (bitCountedPower call.1 call.2.1 call.2.2).2

theorem source_calls_admitted :
    sourceCalls.length = 7 ∧ ∀ call ∈ sourceCalls, admittedCall call := by
  constructor
  · decide
  · intro call member
    simp only [sourceCalls, List.mem_cons, List.not_mem_nil,
      or_false] at member
    rcases member with h | h | h | h | h | h | h <;>
      subst call <;> dsimp [admittedCall] <;> decide +kernel

theorem admitted_calls_cost_le (calls : List (Nat × Nat × Nat))
    (admitted : ∀ call ∈ calls, admittedCall call) :
    (calls.map callCost).sum ≤ calls.length * 538000000 := by
  induction calls with
  | nil => simp
  | cons call rest ih =>
      have current := admitted call (by simp)
      have tail := ih (fun value inside => admitted value (by simp [inside]))
      have price := bit_counted_cost_le_256 call.1 call.2.1 call.2.2
        current.1 current.2.1 current.2.2.1 current.2.2.2
      simp only [List.map_cons, List.sum_cons, List.length_cons,
        Nat.succ_mul, callCost] at *
      omega

theorem top_seven_power_cost_le :
    (sourceCalls.map callCost).sum ≤ 3766000000 := by
  have generic := admitted_calls_cost_le sourceCalls source_calls_admitted.2
  rw [source_calls_admitted.1] at generic
  norm_num at generic ⊢
  exact generic

end Cryptopals.ConcreteRSA61TopPowerWork
