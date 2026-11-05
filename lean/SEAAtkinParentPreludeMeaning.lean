import SEAAtkinParentPreludeWork

set_option autoImplicit false
set_option Elab.async false

/-! Original curve and j meaning is established without the later
all-roots precision boundary. The actual accepted curve guard proves
ellipticity; the actual special-j test proves both coefficients nonzero. -/
namespace Cryptopals.SEAAtkinParentPreludeMeaning

open SEAAtkinParentPreludeWork SEAFieldScalarWork

theorem returned_field (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b value : Int)
    (returned : (compute host p ell a b).result=some (some value)) :
    (value : ZMod p)=6912*(a : ZMod p)^3/(4*(a : ZMod p)^3+27*(b : ZMod p)^2) := by
  have inputs := returned_inputs host p ell a b value returned
  have result := SEAElkiesParentJInverseWork.returned_field host p a (denominator host p a b) value inputs.2.2.1
  unfold denominator at result
  rw [normalize_field host p (Fact.out : Nat.Prime p).pos] at result
  simpa only [SchoofCurveGuardWork.discriminant,Int.cast_add,Int.cast_mul,Int.cast_pow,Int.cast_ofNat] using result

theorem returned_domain (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b value : Int)
    (returned : (compute host p ell a b).result=some (some value)) :
    (3<p ∧ 3≤ell ∧ ell.Prime ∧ p%ell≠0) ∧
      (0≤value ∧ value<p) ∧ (value : ZMod p)≠0 ∧ (value : ZMod p)≠1728 := by
  have inputs := returned_inputs host p ell a b value returned
  have header := (SEAMembershipHeaderWork.accepted_iff host p ell).mp inputs.1
  have canonical := SEAElkiesParentJInverseWork.returned_canonical host p a (denominator host p a b) value inputs.2.2.1
  have special := (SEAElkiesParentSpecialJWork.accepted_field_iff host p value canonical.2).mp inputs.2.2.2
  exact ⟨header,canonical.2,special⟩

theorem returned_bits (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b value : Int)
    (returned : (compute host p ell a b).result=some (some value)) : value.natAbs.size≤p.size :=
  SchoofCrtStepWork.canonical_bits value p p.size (returned_domain host p ell a b value returned).2.1 (Nat.le_refl _)

theorem returned_elliptic (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b value : Int)
    (returned : (compute host p ell a b).result=some (some value)) :
    (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic := by
  have inputs := returned_inputs host p ell a b value returned
  exact SEAElkiesCheckedGuards.curve_isElliptic host p (returned_domain host p ell a b value returned).1.1 a b inputs.2.1

theorem returned_coefficients_nonzero (host : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b value : Int)
    (returned : (compute host p ell a b).result=some (some value)) :
    (a : ZMod p)≠0 ∧ (b : ZMod p)≠0 := by
  have domain := returned_domain host p ell a b value returned
  have formula := returned_field host p ell a b value returned
  have aNonzero : (a : ZMod p)≠0 := by
    intro zero
    apply domain.2.2.1
    simpa only [zero,zero_pow (by decide : (3 : Nat)≠0),mul_zero,zero_div] using formula
  have four : (4 : ZMod p)≠0 := by
    intro zero
    have divides := (ZMod.natCast_eq_zero_iff 4 p).mp zero
    have bound := Nat.le_of_dvd (by decide : 0<4) divides
    have odd := (Fact.out : Nat.Prime p).eq_two_or_odd.resolve_left (by have minimum := domain.1.1; omega)
    have minimum := domain.1.1
    omega
  refine ⟨aNonzero,?_⟩
  intro zero
  apply domain.2.2.2
  rw [formula,zero]
  simp only [zero_pow (by decide : (2 : Nat)≠0),mul_zero,add_zero]
  field_simp [four,aNonzero]
  ring

end Cryptopals.SEAAtkinParentPreludeMeaning
