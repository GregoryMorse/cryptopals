import SEAAtkinCandidateLegendreMeaning

set_option autoImplicit false
set_option Elab.async false

/-! The real Legendre helpers validate both the odd-prime entry and the
Euler return alphabet. These are derived properties on the public
accepted domain, rather than an unpriced exception being ignored. -/
namespace Cryptopals.SEAAtkinCandidateEulerDomain

open SEAAtkinCandidateLegendreWork SEAAtkinCandidateLegendreMeaning SEAModularRootPowerWork

theorem odd_domain (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell) :
    3≤ell ∧ ell%2=1 :=
  ⟨by omega,(Fact.out : Nat.Prime ell).eq_two_or_odd.resolve_left (by omega)⟩

theorem power_alphabet (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell) (raw : Int) :
    (powered host ell raw).value=0 ∨ (powered host ell raw).value=1 ∨
      (powered host ell raw).value=((ell-1 : Nat) : Int) := by
  have odd := (odd_domain ell large).2
  have exponent : eulerExponent ell=ell/2 := by unfold eulerExponent; omega
  rw [SEAAtkinCandidateLegendreMeaning.power_value]
  by_cases zero : (raw : ZMod ell)=0
  · have positive : 0<eulerExponent ell := by unfold eulerExponent; omega
    left
    rw [zero,zero_pow (by omega : eulerExponent ell≠0),ZMod.val_zero,Nat.cast_zero]
  · have options := ZMod.pow_div_two_eq_neg_one_or_one ell zero
    rw [←exponent] at options
    rcases options with one | negative
    · right; left
      rw [one,ZMod.val_one]
      norm_cast
    · right; right
      rw [negative,negative_one_val]

theorem no_euler_error (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell) (raw : Int)
    (notNegative : (powered host ell raw).value≠((ell-1 : Nat) : Int)) :
    (powered host ell raw).value=0 ∨ (powered host ell raw).value=1 := by
  rcases power_alphabet host ell large raw with zero | one | negative
  · exact Or.inl zero
  · exact Or.inr one
  · exact False.elim (notNegative negative)

theorem returned_alphabet (host : Bool) (ell : Nat) [Fact (Nat.Prime ell)] (large : 2<ell) (raw : Int) :
    (compute host ell raw).value = -1 ∨ (compute host ell raw).value=0 ∨ (compute host ell raw).value=1 := by
  change symbol ell (powered host ell raw).value = -1 ∨
    symbol ell (powered host ell raw).value=0 ∨ symbol ell (powered host ell raw).value=1
  unfold symbol
  split
  · exact Or.inl rfl
  · rename_i notNegative
    exact Or.inr (no_euler_error host ell large raw notNegative)

end Cryptopals.SEAAtkinCandidateEulerDomain
