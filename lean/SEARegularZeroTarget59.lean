import SEARegularCyclicKernel59
import SEARegularDiscriminant59
import SEAZeroTargetSigns59

set_option autoImplicit false
set_option maxHeartbeats 2800000

/-! The manual zero-dj reference contains the actual signed regular
target, or explicitly exhausts its bounded nonresidue scan. No missed
square or favored sign is hidden in a success assumption. -/
namespace Cryptopals.SEARegularZeroTarget59

open Polynomial
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesRationalGuards59
open SEAEtaRationalPolynomial59 SEAEtaRationalDirection59 SEAEtaRegularProgram59
open SEARegularCompiledKernel59 SEARegularCyclicKernel59 SEARegularRecoveryAcceptance59
open SEARegularDiscriminant59 SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59
open SEAZeroTargetSigns59 SEAManualSquareRoot59

noncomputable local instance polynomialSemiring (ell : Nat) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

theorem accepted_discriminant {F : Type*} [Field F]
    (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell) (f : Coefficients ell →+* F) (x y : F)
    (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (evaluation f x y) (branchWitness ell terms)) :
    value (evaluation f x y) (fourth (relation ell terms) ell (SEAEtaParameters.sourceS ell))^3-
      value (evaluation f x y) (sixth (relation ell terms) ell (SEAEtaParameters.sourceS ell))^2=
        1728*value (evaluation f x y) (targetDeltaExpression ell terms) := by
  let v := evaluation f x y
  let P := relation ell terms
  let s := SEAEtaParameters.sourceS ell
  have ellNZ := small_integer_nonzero ell f ell (by omega) (by omega)
  have twoNZ := small_integer_nonzero ell f 2 (by omega) (by omega)
  have : NeZero (2:F) := ⟨twoNZ⟩
  have : NeZero (3:F) := ⟨small_integer_nonzero ell f 3 (by omega) (by omega)⟩
  obtain ⟨aGood,_,_,bGood,_⟩ := branch_supplies_inputs ell terms v ellNZ twoNZ accepted
  have fourGood : Good v (four (A := Coefficients ell)) := ((good_times v _ _).mp aGood).2
  have fourthGood := ((branch_good_iff ell terms v).mp accepted).2.2
  have sixthGood : Good v (sixth P ell s) := ((good_times v _ _).mp bGood).2
  have leftGood : Good v (differenceExpression ell terms) :=
    (good_minus v _ _).mpr ⟨good_power v _ _ fourthGood,good_power v _ _ sixthGood⟩
  have sourceDeltaGood : Good v ((power (four (A := Coefficients ell)) 3-
      power (four (A := Coefficients ell)) 2)/natural 1728) :=
    (good_divide v _ _).mpr ⟨(good_minus v _ _).mpr
      ⟨good_power v _ _ fourGood,good_power v _ _ fourGood⟩,good_natural v _,
        by simpa only [value_natural,Nat.cast_ofNat] using (invariant_constant_nonzero (F := F))⟩
  have deltaGood : Good v (targetDeltaExpression ell terms) :=
    (good_divide v _ _).mpr ⟨(good_times v _ _).mpr
      ⟨sourceDeltaGood,good_power v _ _ (good_atom v _)⟩,
        good_power v _ _ (good_natural v _),by simpa only [value_power,value_natural] using pow_ne_zero 12 ellNZ⟩
  have identity := specialized_discriminant zeta ell terms primitive f x y root accepted leftGood
    ((good_times v _ _).mpr ⟨good_natural v 1728,deltaGood⟩)
  simpa only [differenceExpression,value_sub,value_power,value_mul,value_natural,Nat.cast_ofNat] using identity

theorem accepted_delta_nonzero {F : Type*} [Field F] (ell terms : Nat) (large : 2<ell)
    (f : Coefficients ell →+* F) (x y : F) (accepted : Good (evaluation f x y) (branchWitness ell terms)) :
    value (evaluation f x y) (targetDeltaExpression ell terms)≠0 := by
  have : NeZero (2:F) := ⟨small_integer_nonzero ell f 2 (by omega) (by omega)⟩
  have : NeZero (3:F) := ⟨small_integer_nonzero ell f 3 (by omega) (by omega)⟩
  obtain ⟨yNZ,ordinary⟩ := accepted_parameters ell terms f x y accepted
  obtain ⟨xValue,jValue⟩ := argument_values f x y
  have productNZ := ((inverse_guard_iff _ _).mp (((branch_good_iff ell terms _).mp accepted).1)).2
  change value (evaluation f x y) (j*(j-natural 1728)*dg (relation ell terms))≠0 at productNZ
  have dgNZ := (mul_ne_zero_iff.mp (by simpa only [value_mul] using productNZ)).2
  have xNZ : x≠0 := by
    change value (evaluation f x y) (SEAEtaRationalDirection59.eta*_)≠0 at dgNZ
    simpa only [value_mul,xValue] using (mul_ne_zero_iff.mp dgNZ).1
  have sourceDelta : ((y/(y-1728))^3-(y/(y-1728))^2)/1728=y^2/(y-1728)^3 := by
    field_simp [ordinary,invariant_constant_nonzero (F := F)]
    ring
  simp only [targetDeltaExpression,value_div,value_mul,value_sub,value_power,value_natural,value_four,xValue,Nat.cast_ofNat]
  rw [sourceDelta]
  exact div_ne_zero (mul_ne_zero (div_ne_zero (pow_ne_zero 2 yNZ) (pow_ne_zero 3 ordinary))
    (pow_ne_zero _ xNZ)) (pow_ne_zero 12 (small_integer_nonzero ell f ell (by omega) (by omega)))

theorem manual_reference_complete_or_exhausted (p ell terms budget : Nat)
    [Fact (Nat.Prime p)] [NeZero ell] [Fact (Nat.Prime ell)]
    (zeta : Complexˣ) (primitive : IsPrimitiveRoot zeta ell) (largeEll : 2<ell) (largeP : 2<p)
    (f : Coefficients ell →+* ZMod p) (x y : ZMod p)
    (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (evaluation f x y) (branchWitness ell terms)) :
    let v := evaluation f x y
    let four := value v (fourth (relation ell terms) ell (SEAEtaParameters.sourceS ell))
    let delta := value v (targetDeltaExpression ell terms)
    let radicand := (four^3/delta-1728)*delta
    manualRoot p budget radicand=.error () ∨
      ∃ r, manualRoot p budget radicand=.ok (some r) ∧ r<p ∧
        value v (targetB (relation ell terms) ell (SEAEtaParameters.sourceS ell))∈targetSigns ell (r:ZMod p) := by
  let v := evaluation f x y
  let four := value v (fourth (relation ell terms) ell (SEAEtaParameters.sourceS ell))
  let six := value v (sixth (relation ell terms) ell (SEAEtaParameters.sourceS ell))
  let delta := value v (targetDeltaExpression ell terms)
  let radicand := (four^3/delta-1728)*delta
  have identity := accepted_discriminant zeta ell terms primitive largeEll f x y root accepted
  have deltaNZ := accepted_delta_nonzero ell terms largeEll f x y accepted
  have squareLaw : radicand=six^2 := target_radicand four six delta deltaNZ identity
  have square : IsSquare radicand := by rw [squareLaw]; exact ⟨six,by ring⟩
  change manualRoot p budget radicand=.error () ∨ _
  cases returned : manualRoot p budget radicand with
  | error failure => cases failure; exact Or.inl rfl
  | ok result =>
    cases result with
    | none => exact False.elim (((manual_none_iff_nonsquare p largeP budget radicand).mp returned) square)
    | some r =>
      obtain ⟨verified,bounded⟩ := manual_root_sound p largeP budget radicand r returned
      refine Or.inr ⟨r,rfl,bounded,?_⟩
      have covered := target_signs_cover_sixth ell six (r:ZMod p) (verified.trans squareLaw)
      simpa only [targetB,value_mul,value_neg,value_natural,value_power,Nat.cast_ofNat] using covered

end Cryptopals.SEARegularZeroTarget59
