import SEAMembershipHeaderWork
import SEAElkiesCheckedGuards
import SEAElkiesParentBoundaryWork
import SEAElkiesParentJInverseWork
import SEAElkiesParentSpecialJWork

set_option autoImplicit false
set_option Elab.async false

/-! The parent's complete once-only guard and j prelude, before relation
generation. Bad arguments/singularity, ordinary Schoof deferral and a ready
j value are distinct outcomes. All paid prefixes use original inputs; the
actual manual inverse is proved to exist on the reached prime-field path. -/
namespace Cryptopals.SEAElkiesParentPreludeWork

open SEAFieldScalarWork

structure Report where
  result : Option (Option Int)
  work : Nat

def parameterBits (a b : Int) : Nat := max a.natAbs.size b.natAbs.size

def denominator (csharp : Bool) (p : Nat) (a b : Int) : Int :=
  normalize csharp p (SchoofCurveGuardWork.discriminant a b)

def compute (csharp : Bool) (p ell : Nat) (a b : Int) : Report :=
  let header := SEAMembershipHeaderWork.compute csharp p ell
  if header.accepted then
    let curve := SEAElkiesCheckedGuards.curve csharp p a b
    if curve.accepted then
      let boundary := SEAElkiesParentBoundaryWork.compute csharp p ell
      if boundary.accepted then
        let j := SEAElkiesParentJInverseWork.compute csharp p a (denominator csharp p a b)
        match j.value with
        | none => ⟨none,header.work+curve.work+boundary.work+j.work+4⟩
        | some value =>
            let special := SEAElkiesParentSpecialJWork.compute csharp p value
            ⟨if special.accepted then some (some value) else some none,
              header.work+curve.work+boundary.work+j.work+special.work+6⟩
      else ⟨some none,header.work+curve.work+boundary.work+3⟩
    else ⟨none,header.work+curve.work+2⟩
  else ⟨none,header.work+1⟩

def budget (p ell : Nat) (a b : Int) : Nat :=
  SEAKernelHeaderWork.budget p ell+SEAElkiesCheckedGuards.curveBudget p (parameterBits a b)+
    SEAElkiesParentBoundaryWork.budget p ell+SEAElkiesParentJInverseWork.budget p (parameterBits a b) p.size+
    SEAElkiesParentSpecialJWork.budget p p.size+6

attribute [local irreducible] SEAMembershipHeaderWork.compute SEAElkiesCheckedGuards.curve
  SEAElkiesParentBoundaryWork.compute SEAElkiesParentJInverseWork.compute SEAElkiesParentSpecialJWork.compute

theorem denominator_canonical (csharp : Bool) (p : Nat) (positive : 0 < p) (a b : Int) :
    0 ≤ denominator csharp p a b ∧ denominator csharp p a b < (p : Int) := normalize_canonical csharp p positive _

theorem denominator_bits (csharp : Bool) (p : Nat) (positive : 0 < p) (a b : Int) :
    (denominator csharp p a b).natAbs.size ≤ p.size := normalize_bits csharp p positive _

theorem reached_inverse_exists (csharp : Bool) (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    (curve : (SEAElkiesCheckedGuards.curve csharp p a b).accepted=true) :
    ∃ value, (SEAElkiesParentJInverseWork.compute csharp p a (denominator csharp p a b)).value=some value := by
  have nonzero := (SEAElkiesCheckedGuards.curve_accepted_iff csharp p (Fact.out : Nat.Prime p).pos a b).mp curve
  apply SEAElkiesParentJInverseWork.prime_nonzero_succeeds
  unfold denominator
  rw [normalize_field csharp p (Fact.out : Nat.Prime p).pos]
  intro zero
  exact nonzero (Int.emod_eq_zero_of_dvd ((ZMod.intCast_zmod_eq_zero_iff_dvd _ p).mp zero))

theorem complete_cost (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b : Int) :
    (compute csharp p ell a b).work ≤ budget p ell a b := by
  have headerCost := SEAMembershipHeaderWork.complete_cost csharp p ell
  have curveCost := SEAElkiesCheckedGuards.curve_cost csharp p (parameterBits a b)
    (Fact.out : Nat.Prime p).pos a b (Nat.le_max_left _ _) (Nat.le_max_right _ _)
  have boundaryCost := SEAElkiesParentBoundaryWork.complete_cost csharp p ell
  have jCost := SEAElkiesParentJInverseWork.complete_cost csharp p (parameterBits a b) p.size a
    (denominator csharp p a b) (Nat.le_max_left _ _) (denominator_bits csharp p (Fact.out : Nat.Prime p).pos a b)
  unfold compute
  dsimp only
  split_ifs with header curve boundary
  · cases found : (SEAElkiesParentJInverseWork.compute csharp p a (denominator csharp p a b)).value with
    | none => dsimp only; unfold budget; omega
    | some value =>
        have valid := SEAElkiesParentJInverseWork.returned_canonical csharp p a (denominator csharp p a b) value found
        have bits := SchoofCrtStepWork.canonical_bits value p p.size valid.2 (Nat.le_refl _)
        have specialCost := SEAElkiesParentSpecialJWork.complete_cost csharp p p.size (Fact.out : Nat.Prime p).pos value bits
        dsimp only
        unfold budget
        omega
  · dsimp only; unfold budget; omega
  · dsimp only; unfold budget; omega
  · dsimp only; unfold budget; omega

theorem header_rejection_prefix (csharp : Bool) (p ell : Nat) (a b : Int)
    (rejected : (SEAMembershipHeaderWork.compute csharp p ell).accepted=false) :
    compute csharp p ell a b=⟨none,(SEAMembershipHeaderWork.compute csharp p ell).work+1⟩ := by
  simp only [compute,rejected,Bool.false_eq_true,ite_false]

theorem boundary_deferral_prefix (csharp : Bool) (p ell : Nat) (a b : Int)
    (header : (SEAMembershipHeaderWork.compute csharp p ell).accepted=true)
    (curve : (SEAElkiesCheckedGuards.curve csharp p a b).accepted=true)
    (rejected : (SEAElkiesParentBoundaryWork.compute csharp p ell).accepted=false) :
    compute csharp p ell a b=⟨some none,(SEAMembershipHeaderWork.compute csharp p ell).work+
      (SEAElkiesCheckedGuards.curve csharp p a b).work+(SEAElkiesParentBoundaryWork.compute csharp p ell).work+3⟩ := by
  simp only [compute,ite_eq_left header,ite_eq_left curve,rejected,Bool.false_eq_true,ite_false]

theorem returned_inputs (csharp : Bool) (p ell : Nat) (a b value : Int)
    (returned : (compute csharp p ell a b).result=some (some value)) :
    (SEAMembershipHeaderWork.compute csharp p ell).accepted=true ∧
      (SEAElkiesCheckedGuards.curve csharp p a b).accepted=true ∧
      (SEAElkiesParentBoundaryWork.compute csharp p ell).accepted=true ∧
      (SEAElkiesParentJInverseWork.compute csharp p a (denominator csharp p a b)).value=some value ∧
      (SEAElkiesParentSpecialJWork.compute csharp p value).accepted=true := by
  unfold compute at returned
  dsimp only at returned
  split_ifs at returned with header curve boundary
  · cases found : (SEAElkiesParentJInverseWork.compute csharp p a (denominator csharp p a b)).value with
    | none => rw [found] at returned; cases returned
    | some j =>
        rw [found] at returned
        dsimp only at returned
        split_ifs at returned with special
        · have equal := Option.some.inj (Option.some.inj returned)
          subst value
          exact ⟨header,curve,boundary,rfl,special⟩
        · cases returned
  all_goals cases returned

theorem returned_field (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b value : Int)
    (returned : (compute csharp p ell a b).result=some (some value)) :
    (value : ZMod p)=6912*(a : ZMod p)^3/(4*(a : ZMod p)^3+27*(b : ZMod p)^2) := by
  have inputs := returned_inputs csharp p ell a b value returned
  have result := SEAElkiesParentJInverseWork.returned_field csharp p a (denominator csharp p a b) value inputs.2.2.2.1
  unfold denominator at result
  rw [normalize_field csharp p (Fact.out : Nat.Prime p).pos] at result
  simpa only [SchoofCurveGuardWork.discriminant,Int.cast_add,Int.cast_mul,Int.cast_pow,Int.cast_ofNat] using result

theorem returned_domain (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b value : Int)
    (returned : (compute csharp p ell a b).result=some (some value)) :
    max 7 ell < p ∧ ell.Prime ∧ (value : ZMod p)≠0 ∧ (value : ZMod p)≠1728 := by
  have inputs := returned_inputs csharp p ell a b value returned
  have auxiliary := (SEAMembershipHeaderWork.accepted_iff csharp p ell).mp inputs.1
  have canonical := SEAElkiesParentJInverseWork.returned_canonical csharp p a (denominator csharp p a b) value inputs.2.2.2.1
  have special := (SEAElkiesParentSpecialJWork.accepted_field_iff csharp p value canonical.2).mp inputs.2.2.2.2
  exact ⟨SEAElkiesParentBoundaryWork.local_precision_domain csharp p ell inputs.2.2.1,auxiliary.2.2.1,special⟩

theorem returned_elliptic (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b value : Int)
    (returned : (compute csharp p ell a b).result=some (some value)) :
    (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic := by
  have inputs := returned_inputs csharp p ell a b value returned
  have boundary := (SEAElkiesParentBoundaryWork.accepted_iff csharp p ell).mp inputs.2.2.1
  exact SEAElkiesCheckedGuards.curve_isElliptic csharp p (by omega) a b inputs.2.1

theorem returned_coefficients_nonzero (csharp : Bool) (p ell : Nat) [Fact (Nat.Prime p)] (a b value : Int)
    (returned : (compute csharp p ell a b).result=some (some value)) :
    (a : ZMod p)≠0 ∧ (b : ZMod p)≠0 := by
  have inputs := returned_inputs csharp p ell a b value returned
  have domain := returned_domain csharp p ell a b value returned
  have formula := returned_field csharp p ell a b value returned
  have aNonzero : (a : ZMod p)≠0 := by
    intro zero
    apply domain.2.2.1
    simpa only [zero,zero_pow (by decide : (3 : Nat)≠0),mul_zero,zero_div] using formula
  have four : (4 : ZMod p)≠0 :=
    SEAElkiesParentBoundaryWork.local_denominator_nonzero csharp p ell inputs.2.2.1 4
      (by decide) (by omega)
  refine ⟨aNonzero,?_⟩
  intro zero
  apply domain.2.2.2
  rw [formula,zero]
  simp only [zero_pow (by decide : (2 : Nat)≠0),mul_zero,add_zero]
  field_simp [four,aNonzero]
  ring

end Cryptopals.SEAElkiesParentPreludeWork
