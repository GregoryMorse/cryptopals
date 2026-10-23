import SEACompiledClosureTransfer59
import SEACompiledSourceCurve59

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! The computed generic kernel at every accepted specialized eta root
is an actual prime cyclic kernel. Its source smoothness, division and
scalar closure are all derived, rather than supplied geometric premises. -/
namespace Cryptopals.SEACompiledCyclicKernel59

open Polynomial QuadraticTwistCount WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEACompiledSourceCurve59
open SEACompiledCanonicalKernel59 SEACompiledDivisionTransfer59 SEACompiledClosureTransfer59
open SEAEtaRationalExpression59 SEACanonicalLiteralKernel59 SEAElkiesCyclicKernel
open SEAElkiesKernelIdentification SEACyclicClosureIdentity59

noncomputable local instance polynomialSemiring (ell : ℕ) : Semiring (Polynomial (Coefficients ell)) :=
  (Polynomial.commRing (R := Coefficients ell)).toSemiring

variable {F : Type} [Field F] [DecidableEq F] [IsAlgClosed F]

theorem specialized_kernel_is_cyclic (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* F) (x y : F)
    (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (recoveryWitness ell terms)) :
    ∃ P : (shortCurve (canonicalA y) (canonicalB y)).Point, addOrderOf P=ell ∧
      specializedKernel ell terms f x y=cyclicKernel Point.xCoord P ((ell-1)/2) := by
  have := accepted_canonical_is_elliptic ell terms large f x y accepted
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d, h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  have positive : 0<(ell-1)/2 := by omega
  obtain ⟨monic, degree⟩ := native_kernel_monic_degree f (SEACompiledCanonicalKernel59.relation ell terms)
    ell (SEAEtaParameters.sourceS ell) (canonicalA y) (canonicalB y) x
  have divides := specialized_kernel_divides_canonical zeta ell terms primitive large f x y root accepted
  have identities : ∀ n : ℕ, 0<n → n≤(ell-1)/2 → specializedKernel ell terms f x y ∣
      SEAUniversalKernelClosure59.homogeneousSubstitution ((ell-1)/2) (specializedKernel ell terms f x y)
        ((SchoofTorsionRing.shortCurve (canonicalA y) (canonicalB y)).Φ (n:Int))
        ((SchoofTorsionRing.shortCurve (canonicalA y) (canonicalB y)).ΨSq (n:Int)) := by
    intro n hn within
    have identity := specialized_native_closure_divides zeta ell terms primitive large f x y root accepted n hn within
    obtain ⟨scalarMap, etaValue, _, aValue, bValue⟩ := specialized_argument_values ell f x y
    dsimp only at identity
    rw [scalarMap, etaValue, aValue, bValue] at identity
    exact identity
  have prime : Nat.Prime (2*((ell-1)/2)+1) := by rw [← shape]; exact Fact.out
  have divides' : specializedKernel ell terms f x y ∣
      (SchoofTorsionRing.shortCurve (canonicalA y) (canonicalB y)).preΨ
        ((2*((ell-1)/2)+1:ℕ):Int) := by
    rw [← shape]
    exact divides
  obtain ⟨P, order, kernel⟩ := factor_from_scalar_identities (canonicalA y) (canonicalB y)
    ((ell-1)/2) positive prime (specializedKernel ell terms f x y) monic degree divides' identities
  exact ⟨P, order.trans shape.symm, kernel⟩

theorem specialized_kernel_root_subgroup (zeta : ℂˣ) (ell terms : ℕ)
    [NeZero ell] [Fact (Nat.Prime ell)] (primitive : IsPrimitiveRoot zeta ell) (large : 2<ell)
    (f : Coefficients ell →+* F) (x y : F)
    (root : (SEAEtaUniversalNewton59.fiber ell terms y).IsRoot x)
    (accepted : Good (Polynomial.eval₂RingHom (Polynomial.eval₂RingHom f y) x)
      (recoveryWitness ell terms)) :
    ∃ P : (shortCurve (canonicalA y) (canonicalB y)).Point, addOrderOf P=ell ∧
      ∀ Q : (shortCurve (canonicalA y) (canonicalB y)).Point, Q≠0 →
        ((specializedKernel ell terms f x y).eval (Point.xCoord Q)=0 ↔ Q∈AddSubgroup.zmultiples P) := by
  have := accepted_canonical_is_elliptic ell terms large f x y accepted
  obtain ⟨P, order, kernel⟩ := specialized_kernel_is_cyclic zeta ell terms primitive large f x y root accepted
  have shape : ell=2*((ell-1)/2)+1 := by
    obtain ⟨d, h⟩ := (Fact.out : Nat.Prime ell).odd_of_ne_two (by omega)
    omega
  refine ⟨P, order, ?_⟩
  intro Q nonzero
  rw [kernel]
  exact cyclic_kernel_root_iff P ((ell-1)/2) (order.trans shape) Point.xCoord Point.xCoord_neg
    (abscissa_fibers _ _) Q nonzero

end Cryptopals.SEACompiledCyclicKernel59
