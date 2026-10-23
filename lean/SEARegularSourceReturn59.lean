import SEARegularRetry59
import SEAFieldCheckedReturn59
import SEASelectedEtaRoots59

set_option autoImplicit false
set_option maxHeartbeats 3000000

/-! Compose the literal generated root selector and checked denominator
return with the complete regular retry. Unsupported roots and failed
guards remain explicit fallback branches; accepted branches have no
supplied eta-root, inverse-acceptance or returned-scalar premise. -/
namespace Cryptopals.SEARegularSourceReturn59

open Polynomial WeierstrassCurve.Affine
open SEAEtaLocalizedNorm59 SEAEtaCanonicalModel59 SEAEtaRationalExpression59
open SEAEtaRationalDirection59 SEARegularCompiledKernel59 SEARegularCyclicKernel59
open SEAUnitCheckedExpression59 SEAFieldCheckedReturn59
open SEARegularRetry59 SEAElkiesInstantiatedCallbacks SEAReconstructedRetry59
open SEAReconstructedBounded59 SEACyclicKernelFrobenius59

noncomputable def integerJ (p : Nat) [Fact (Nat.Prime p)] (a b : ZMod p) : Int :=
  ((jInvariant a b).val:Int)

theorem integer_j_cast (p : Nat) [Fact (Nat.Prime p)] (a b : ZMod p) :
    (integerJ p a b:ZMod p)=jInvariant a b := by
  simp only [integerJ,Int.cast_natCast,ZMod.natCast_zmod_val]

theorem selected_checked_retry_bounded (p d terms budget : Nat)
    [Fact (Nat.Prime p)] [Fact (Nat.Prime (2*d+1))] [DecidableEq (Ω p)]
    (positive : 0<d) (admissible : 2*d+2<p) (a b : Int)
    [(QuadraticTwistCount.shortCurve (a:ZMod p) (b:ZMod p)).IsElliptic]
    (aNZ : (a:ZMod p)≠0) (bNZ : (b:ZMod p)≠0) (integerRelation : Bool) (difference : List Int)
    (x checked : ZMod p)
    (selected : x∈SEASelectedEtaRoots59.roots p (2*d+1) terms budget integerRelation
      (integerJ p (a:ZMod p) (b:ZMod p)) difference)
    (accepted : checkedValue (evaluation (primeSpecialization p (2*d+1) admissible) x (jInvariant (a:ZMod p) (b:ZMod p)))
      (branchWitness (2*d+1) terms)=some checked) (python : Bool) :
    let K := SEARegularOriginalKernel59.nativeKernel (2*d+1) terms (primeSpecialization p (2*d+1) admissible)
      (a:ZMod p) (b:ZMod p) x
    ∃ ctx : Context p (Ω p), ctx.hom=algebraMap (ZMod p) (Ω p) ∧ ctx.original=K ∧
      ctx.curve=SchoofTorsionRing.cubic (a:ZMod p) (b:ZMod p) ∧ ctx.a=(a:ZMod p) ∧ ctx.python=python ∧
      eigenvalueAttempts p d ctx K≤4*d-1 ∧
      ∃ scalar : Fin (2*d+1), 0<scalar.val ∧ eigenvalueRetry p d ctx K=some scalar.val ∧
        (SchoofGeneralFrobenius.actualTrace p a b:ZMod (2*d+1))=
          (scalar.val:ZMod (2*d+1))+(p:ZMod (2*d+1))/(scalar.val:ZMod (2*d+1)) := by
  have : NeZero (2*d+1) := ⟨by omega⟩
  have : NeZero (2:ZMod p) := ⟨small_integer_nonzero (2*d+1) (primeSpecialization p (2*d+1) admissible)
    2 (by omega) (by omega)⟩
  have root := SEASelectedEtaRoots59.returned_root p (2*d+1) terms budget (by omega) admissible integerRelation
    (integerJ p (a:ZMod p) (b:ZMod p)) difference x selected
  rw [integer_j_cast] at root
  have good := ((checked_value_some_iff _ _ checked).mp accepted).1
  exact accepted_regular_retry_bounded p d terms positive admissible a b x aNZ bNZ root good python

theorem rejected_guard_is_fallback (p ell terms : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    (admissible : ell+1<p) (a b x : ZMod p) :
    checkedValue (evaluation (primeSpecialization p ell admissible) x (jInvariant a b)) (branchWitness ell terms)=none ↔
      ¬Good (evaluation (primeSpecialization p ell admissible) x (jInvariant a b)) (branchWitness ell terms) :=
  checked_value_none_iff _ _

theorem selected_root_work_bound (p d terms budget : Nat) [Fact (Nat.Prime p)] [NeZero (2*d+1)]
    (positive : 0<d) (integerRelation : Bool) (j : Int) (difference : List Int) :
    (SEASelectedEtaRoots59.roots p (2*d+1) terms budget integerRelation j difference).length*(4*d-1)≤8*d-2 := by
  have length := SEASelectedEtaRoots59.roots_length_le_two p (2*d+1) terms budget integerRelation j difference
  have bound := Nat.mul_le_mul_right (4*d-1) length
  omega

end Cryptopals.SEARegularSourceReturn59
