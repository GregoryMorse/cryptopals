import SEAEtaLevelWork
import Mathlib.Data.Int.Lemmas
import Init.Data.Nat.Bitwise.Lemmas

set_option autoImplicit false

/-! Signed eta-level entry validation. C# performs its actual low-bit even
rejection before the manual scan; Python performs the trial routine's
two-check. The priced loop is computed once and its returned fields shared.
Prime acceptance and every original-input cost bound are conclusions. -/
namespace Cryptopals.SEAEtaLevelGuard

open SchoofCrtStepWork SEAEtaLevelTrial

structure Report where
  accepted : Bool
  factor : Option Nat
  tests : Nat
  checks : Nat
  work : Nat

def comparison (raw : Int) : Nat := charge raw 3+3
def parity (raw : Int) : Nat := charge raw 1+4
def initial (raw : Int) : Nat := charge raw.toNat 2+3

def compute (csharp : Bool) (raw : Int) : Report :=
  let first := comparison raw
  if raw < 3 then ⟨false,none,0,0,first⟩
  else if csharp then
    if raw.toNat &&& 1=0 then ⟨false,some 2,0,0,first+parity raw⟩
    else
      let searched := SEAEtaLevelWork.compute csharp raw.toNat 2 (by omega)
      ⟨searched.value.accepted,searched.value.failure,searched.value.tests,searched.value.checks,
        first+parity raw+searched.work+3⟩
  else
    let searched := SEAEtaLevelWork.compute csharp raw.toNat 2 (by omega)
    ⟨searched.value.accepted,searched.value.failure,searched.value.tests,searched.value.checks,
      first+initial raw+searched.work+3⟩

def budget (raw : Int) : Nat :=
  comparison raw+parity raw+initial raw+SEAEtaLevelWork.budget raw.toNat+3

theorem signed_domain (raw : Int) (entered : ¬raw < 3) :
    3 ≤ raw ∧ 3 ≤ raw.toNat ∧ (raw.toNat : Int)=raw := by
  have cast := Int.toNat_of_nonneg (show 0 ≤ raw by omega)
  omega

theorem bit_guard (n : Nat) : n &&& 1=0 ↔ n%2=0 := by rw [Nat.and_one_is_mod]

theorem prime_not_even (n : Nat) (three : 3 ≤ n) (prime : n.Prime) : ¬n%2=0 := by
  intro zero
  have divides : 2 ∣ n := Nat.dvd_of_mod_eq_zero zero
  rcases (Nat.dvd_prime prime).mp divides with impossible | same <;> omega

theorem accepted_iff (csharp : Bool) (raw : Int) :
    (compute csharp raw).accepted=true ↔ 3 ≤ raw ∧ raw.toNat.Prime := by
  by_cases small : raw < 3
  · simp only [compute,small,ite_true,Bool.false_eq_true]
    constructor
    · intro impossible; cases impossible
    · rintro ⟨domain,_⟩; omega
  · have domain := signed_domain raw small
    have exact := SEAEtaLevelWork.priced_value_iff csharp raw.toNat (by omega)
    cases csharp with
    | false =>
        simp only [compute,small,ite_false,Bool.false_eq_true] at *
        exact exact.trans (by constructor; intro prime; exact ⟨domain.1,prime⟩; intro pair; exact pair.2)
    | true =>
        by_cases even : raw.toNat &&& 1=0
        · have nonprime : ¬raw.toNat.Prime := fun prime => prime_not_even _ domain.2.1 prime ((bit_guard _).mp even)
          simp only [compute,small,ite_false,even,ite_true,Bool.false_eq_true]
          constructor
          · intro impossible; cases impossible
          · rintro ⟨_,prime⟩; exact nonprime prime
        · simp only [compute,small,ite_false,even]
          exact exact.trans (by constructor; intro prime; exact ⟨domain.1,prime⟩; intro pair; exact pair.2)

theorem host_value_agreement (left right : Bool) (raw : Int) :
    (compute left raw).accepted=(compute right raw).accepted := by
  apply Bool.eq_iff_iff.mpr
  rw [accepted_iff,accepted_iff]

theorem small_rejected (csharp : Bool) (raw : Int) (small : raw < 3) :
    (compute csharp raw).accepted=false ∧ (compute csharp raw).work=comparison raw ∧
      (compute csharp raw).tests=0 ∧ (compute csharp raw).checks=0 := by
  simp only [compute,small,ite_true,and_self]

theorem csharp_even_rejected (raw : Int) (domain : 3 ≤ raw) (even : raw.toNat%2=0) :
    (compute true raw).accepted=false ∧ (compute true raw).factor=some 2 ∧
      (compute true raw).tests=0 ∧ (compute true raw).checks=0 ∧
      (compute true raw).work=comparison raw+parity raw := by
  have small : ¬raw < 3 := by omega
  have bit := (bit_guard raw.toNat).mpr even
  simp only [compute,small,ite_false,bit,ite_true,and_self]

theorem complete_cost (csharp : Bool) (raw : Int) : (compute csharp raw).work ≤ budget raw := by
  by_cases small : raw < 3
  · simp only [compute,small,ite_true,budget]
    omega
  · have domain := signed_domain raw small
    have priced := SEAEtaLevelWork.priced_loop_cost csharp raw.toNat (by omega)
    have bounded : (SEAEtaLevelWork.compute csharp raw.toNat 2 (by omega)).work ≤ SEAEtaLevelWork.budget raw.toNat := by
      dsimp only [SEAEtaLevelWork.budget]
      rw [Nat.add_mul,Nat.one_mul]
      omega
    cases csharp <;> simp only [compute,small,Bool.false_eq_true,↓reduceIte,budget]
    · omega
    · split <;> dsimp only <;> omega

theorem tested_prefix_bound (csharp : Bool) (raw : Int) :
    (compute csharp raw).tests ≤ raw.toNat.sqrt-1 := by
  have bound := SEAEtaLevelWork.source_test_bound csharp raw.toNat
  rw [← SEAEtaLevelWork.value_exact] at bound
  by_cases small : raw < 3
  · simp only [compute,small,ite_true]
    omega
  · cases csharp <;> simp only [compute,small,Bool.false_eq_true,↓reduceIte]
    · exact bound
    · split <;> dsimp only <;> omega

theorem check_bound (csharp : Bool) (raw : Int) :
    (compute csharp raw).checks ≤ raw.toNat.sqrt := by
  by_cases small : raw < 3
  · simp only [compute,small,ite_true]
    omega
  · have domain := signed_domain raw small
    have bound := SEAEtaLevelWork.source_check_bound csharp raw.toNat (by omega)
    rw [← SEAEtaLevelWork.value_exact] at bound
    cases csharp <;> simp only [compute,small,Bool.false_eq_true,↓reduceIte]
    · exact bound
    · split <;> dsimp only <;> omega

end Cryptopals.SEAEtaLevelGuard
