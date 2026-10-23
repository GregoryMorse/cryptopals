import SEARegularKernelTransfer59
import SEARegularRecoveryAcceptance59

set_option autoImplicit false
set_option maxHeartbeats 2800000

/-! The regular program at every accepted finite-field eta root computes
an actual cyclic kernel. Division, scalar closure and source smoothness
are conclusions, including when dj is zero. -/
namespace Cryptopals.SEARegularCyclicKernel59

open Polynomial QuadraticTwistCount WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEACanonicalCurveTransport59
open SEAEtaRationalExpression59 SEAElkiesRationalKernel59 SEAElkiesRationalGuards59
open SEAEtaRationalPolynomial59 SEAEtaRationalDirection59 SEAEtaRegularProgram59
open SEARegularCompiledKernel59 SEARegularKernelTransfer59 SEARegularRecoveryAcceptance59
open SEAElkiesCyclicKernel SEAElkiesKernelIdentification SEACyclicClosureIdentity59
open SEAUniversalKernelRemainder59 SEAUniversalKernelClosure59

noncomputable local instance polynomialSemiring (ell : Nat) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

theorem small_integer_nonzero {F : Type*} [Field F] (ell : Nat) (f : Coefficients ell →+* F)
    (n : Nat) (positive : 0<n) (within : n≤ell+1) : (n:F)≠0 := by
  have unit := mapped_inverse_constraint ell f
  obtain ⟨m,product⟩ := Nat.dvd_factorial positive within
  have castProduct : ((ell+1).factorial:F)=(n:F)*(m:F) := by
    simpa only [Nat.cast_mul] using congrArg (fun k : Nat => (k:F)) product
  intro zero
  rw [castProduct,zero,zero_mul,zero_mul] at unit
  exact zero_ne_one unit

theorem recovery_iff_branch {F : Type*} [Field F] (ell terms : Nat) (large : 2<ell)
    (f : Coefficients ell →+* F) (x y : F) :
    Good (evaluation f x y) (recoveryWitness ell terms) ↔
      Good (evaluation f x y) (branchWitness ell terms) := by
  constructor
  · intro accepted
    exact ((recovery_good_iff ell terms _).mp accepted).1
  · intro branch
    obtain ⟨aGood,bGood,targetAGood,targetBGood,sumGood⟩ := branch_supplies_inputs ell terms (evaluation f x y)
      (small_integer_nonzero ell f ell (by omega) (by omega))
      (small_integer_nonzero ell f 2 (by omega) (by omega)) branch
    apply (recovery_good_iff ell terms _).mpr
    refine ⟨branch,aGood,bGood,?_⟩
    intro i
    unfold kernelExpression
    apply good_kernel_cell _ _ _ _ _ _ _ sumGood
    · intro k _
      exact good_ode_rows _ _ _ _ _ aGood bGood (fun n hn =>
        small_integer_nonzero ell f (2*n+1) (by omega) (by omega))
    · intro k _
      exact good_ode_rows _ _ _ _ _ targetAGood targetBGood (fun n hn =>
        small_integer_nonzero ell f (2*n+1) (by omega) (by omega))
    · intro n positive within
      exact small_integer_nonzero ell f n positive (by omega)

theorem source_values {F : Type*} [Field F] (ell : Nat) (f : Coefficients ell →+* F) (x y : F) :
    value (evaluation f x y) (sourceA ell)=canonicalA y ∧
      value (evaluation f x y) (sourceB ell)=canonicalB y := by
  constructor
  · simp only [sourceA,value_mul,value_neg,value_natural,value_four,canonicalA]
    ring
  · simp only [sourceB,value_mul,value_neg,value_natural,value_four,canonicalB]
    ring

theorem accepted_parameters {F : Type*} [Field F] (ell terms : Nat) (f : Coefficients ell →+* F) (x y : F)
    (accepted : Good (evaluation f x y) (branchWitness ell terms)) : y≠0 ∧ y-1728≠0 := by
  have good := ((branch_good_iff ell terms _).mp accepted).1
  have productNZ := ((inverse_guard_iff _ _).mp good).2
  change value (evaluation f x y) (j*(j-natural 1728)*dg (relation ell terms))≠0 at productNZ
  obtain ⟨_,jValue⟩ := argument_values f x y
  simp only [value_mul,value_sub,value_natural,jValue] at productNZ
  exact mul_ne_zero_iff.mp ((mul_ne_zero_iff.mp productNZ).1)

theorem accepted_is_elliptic {F : Type*} [Field F] (ell terms : Nat) (large : 2<ell)
    (f : Coefficients ell →+* F) (x y : F) (accepted : Good (evaluation f x y) (branchWitness ell terms)) :
    (shortCurve (canonicalA y) (canonicalB y)).IsElliptic := by
  have : NeZero (2:F) := ⟨small_integer_nonzero ell f 2 (by omega) (by omega)⟩
  have : NeZero (3:F) := ⟨small_integer_nonzero ell f 3 (by omega) (by omega)⟩
  obtain ⟨yNZ,ordinary⟩ := accepted_parameters ell terms f x y accepted
  have smooth := canonical_model_smooth y yNZ ordinary
  have sixteen : (16:F)≠0 := by
    convert pow_ne_zero 4 (NeZero.ne (2:F)) using 1
    norm_num
  rw [WeierstrassCurve.isElliptic_iff,isUnit_iff_ne_zero,short_curve_discriminant]
  exact mul_ne_zero (neg_ne_zero.mpr sixteen) smooth

theorem specialized_divides {F : Type*} [Field F] (zeta : Complexˣ) (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* F) (x y : F) (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (evaluation f x y) (branchWitness ell terms)) :
    kernel ell terms (evaluation f x y) ∣ (SchoofTorsionRing.shortCurve (canonicalA y) (canonicalB y)).preΨ (ell:Int) := by
  apply (Polynomial.modByMonic_eq_zero_iff_dvd (kernel_monic_degree ell terms _).1).mp
  apply Polynomial.ext
  intro degree
  have zero := specialized_remainder_zero zeta ell terms primitive large f x y root
    ((recovery_iff_branch ell terms large f x y).mpr accepted) degree
  have sources := source_values ell f x y
  dsimp only [evaluation] at sources
  rw [evaluated_remainder,sources.1,sources.2] at zero
  exact zero.trans (Polynomial.coeff_zero degree).symm

theorem specialized_closed {F : Type*} [Field F] (zeta : Complexˣ) (ell terms : Nat)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* F) (x y : F) (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (evaluation f x y) (branchWitness ell terms))
    (n : Nat) (positive : 0<n) (within : n≤(ell-1)/2) :
    kernel ell terms (evaluation f x y) ∣ homogeneousSubstitution ((ell-1)/2) (kernel ell terms (evaluation f x y))
      ((SchoofTorsionRing.shortCurve (canonicalA y) (canonicalB y)).Φ (n:Int))
      ((SchoofTorsionRing.shortCurve (canonicalA y) (canonicalB y)).ΨSq (n:Int)) := by
  apply (Polynomial.modByMonic_eq_zero_iff_dvd (kernel_monic_degree ell terms _).1).mp
  apply Polynomial.ext
  intro degree
  have zero := specialized_closure_zero zeta ell terms primitive large f x y root
    ((recovery_iff_branch ell terms large f x y).mpr accepted) n degree positive within
  have sources := source_values ell f x y
  dsimp only [evaluation] at sources
  rw [evaluated_closure,sources.1,sources.2] at zero
  exact zero.trans (Polynomial.coeff_zero degree).symm

theorem accepted_kernel_is_cyclic {F : Type} [Field F] [DecidableEq F] [IsAlgClosed F]
    (zeta : Complexˣ) (ell terms : Nat) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell) (f : Coefficients ell →+* F) (x y : F)
    (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (evaluation f x y) (branchWitness ell terms)) :
    ∃ P : (shortCurve (canonicalA y) (canonicalB y)).Point, addOrderOf P=ell ∧
      kernel ell terms (evaluation f x y)=cyclicKernel Point.xCoord P ((ell-1)/2) := by
  have := accepted_is_elliptic ell terms large f x y accepted
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d,h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  obtain ⟨monic,degree⟩ := kernel_monic_degree ell terms (evaluation f x y)
  have prime : Nat.Prime (2*((ell-1)/2)+1) := by rw [← shape]; exact Fact.out
  have divides := specialized_divides zeta ell terms primitive large f x y root accepted
  have divides' : kernel ell terms (evaluation f x y) ∣
      (SchoofTorsionRing.shortCurve (canonicalA y) (canonicalB y)).preΨ ((2*((ell-1)/2)+1:Nat):Int) := by
    rw [← shape]
    exact divides
  obtain ⟨P,order,kernelP⟩ := factor_from_scalar_identities (canonicalA y) (canonicalB y)
    ((ell-1)/2) (by omega) prime (kernel ell terms (evaluation f x y)) monic degree divides'
    (fun n hn within => specialized_closed zeta ell terms primitive large f x y root accepted n hn within)
  exact ⟨P,order.trans shape.symm,kernelP⟩

end Cryptopals.SEARegularCyclicKernel59
