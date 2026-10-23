import SEACanonicalLiteralKernel59
import SEAEtaStageIdentification59
import SEAElkiesGuardScale59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Actual canonical quotient recovery under the compiled native guard
domain. No separate analytic weighted-partial, target or dual guard is
assumed: the accepted source computation supplies them. -/
namespace Cryptopals.SEACanonicalAcceptedKernel59

open Complex UpperHalfPlane MvPolynomial
open SEAElkiesProposalProgram59 SEAElkiesProposalScale59 SEAElkiesProposalGuards59
open SEAElkiesGuardScale59 SEAEtaStageIdentification59 SEACanonicalLiteralKernel59
open SEAEtaLogDerivative59 SEAEtaPartialCalculus59 SEAEtaModularDerivatives59
open SEAEtaActualFourthTarget59 SEAEtaActualSixthTarget59 SEAEtaCanonicalModel59
open SEAEtaCurveTarget59 SEAComplexWeierstrassCurve SEAComplexCanonicalRecovery59
open QuadraticTwistCount SEAElkiesCyclicKernel WeierstrassCurve.Affine

theorem canonical_guards_force_source_forms (P : MvPolynomial (Fin 2) ℂ)
    (ell s : ℕ) (z : UpperHalfPlane) (g : ℂ)
    (accepted : Guards (stages (fieldArithmetic (RingHom.id ℂ) P) ell s
      (canonicalA (jFunction z)) (canonicalB (jFunction z)) g) g) :
    e4 z ≠ 0 ∧ e6 z ≠ 0 := by
  have nativeFour := accepted.four
  change -canonicalA (jFunction z)/3 ≠ 0 at nativeFour
  have jNZ : jFunction z ≠ 0 := by
    intro zero
    apply nativeFour
    rw [zero]
    simp [canonicalA]
  have jSpecial : jFunction z ≠ 1728 := by
    intro special
    apply nativeFour
    rw [special]
    simp [canonicalA]
  have fourNZ : e4 z ≠ 0 := by
    intro zero
    apply jNZ
    simp [jFunction, zero]
  refine ⟨fourNZ, ?_⟩
  intro sixZero
  apply jSpecial
  unfold jFunction
  apply (div_eq_iff (delta_nonzero z z.2)).mpr
  unfold delta
  rw [sixZero]
  ring

theorem canonical_guards_to_source (P : MvPolynomial (Fin 2) ℂ)
    (ell s : ℕ) [NeZero ell] (index : Option (Fin ell)) (z : UpperHalfPlane)
    (accepted : Guards (stages (fieldArithmetic (RingHom.id ℂ) P) ell s
      (canonicalA (jFunction z)) (canonicalB (jFunction z)) (complexConjugate ell index z))
      (complexConjugate ell index z)) :
    Guards (sourceStages P ell s index z) (complexConjugate ell index z) := by
  obtain ⟨fourNZ, sixNZ⟩ := canonical_guards_force_source_forms P ell s z _ accepted
  have qNZ := coordinate_scale_nonzero (sourceA z) (sourceB z)
    (source_a_nonzero z fourNZ) (source_b_nonzero z sixNZ)
  rw [← source_j z,
    canonical_a_is_scaled (sourceA z) (sourceB z) (source_smooth z) (source_b_nonzero z sixNZ),
    canonical_b_is_scaled (sourceA z) (sourceB z) (source_smooth z) (source_b_nonzero z sixNZ)] at accepted
  exact native_guards_unscale (RingHom.id ℂ) P ell s _ _ _ _ qNZ (by norm_num)
    (by exact_mod_cast NeZero.ne ell) accepted

section Actual

variable (zeta : ℂˣ) (ell terms : ℕ) [NeZero ell] [Fact (Nat.Prime ell)]
    (primitive : IsPrimitiveRoot zeta ell) (index : Option (Fin ell)) (z : UpperHalfPlane)
    (accepted : Guards (stages (fieldArithmetic (RingHom.id ℂ)
      (SEAEtaGeneratedRelation59.relation zeta ell terms)) ell (SEAEtaParameters.sourceS ell)
        (canonicalA (jFunction z)) (canonicalB (jFunction z)) (complexConjugate ell index z))
      (complexConjugate ell index z))

include primitive accepted

theorem canonical_guarded_proposal_actual :
    genericProposal (fieldArithmetic (RingHom.id ℂ)
        (SEAEtaGeneratedRelation59.relation zeta ell terms))
      ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
        (complexConjugate ell index z) =
      scaledProposal (coordinateScale (sourceA z) (sourceB z))
        (⟨(quotientCurve z ell index).a₄, (quotientCurve z ell index).a₆,
          -(ell:ℂ)*periodScale*difference ell index z/2⟩ : Proposal ℂ) := by
  obtain ⟨fourNZ, sixNZ⟩ := canonical_guards_force_source_forms _ ell _ z _ accepted
  have raw := canonical_guards_to_source _ ell _ index z accepted
  have actual := guarded_source_proposal_actual zeta ell terms primitive index z raw
  have qNZ := coordinate_scale_nonzero (sourceA z) (sourceB z)
    (source_a_nonzero z fourNZ) (source_b_nonzero z sixNZ)
  rw [← source_j z,
    canonical_a_is_scaled (sourceA z) (sourceB z) (source_smooth z) (source_b_nonzero z sixNZ),
    canonical_b_is_scaled (sourceA z) (sourceB z) (source_smooth z) (source_b_nonzero z sixNZ),
    literal_proposal_scale _ _ _ _ _ _ _ _ qNZ]
  exact congrArg (scaledProposal (coordinateScale (sourceA z) (sourceB z))) actual

theorem canonical_guarded_kernel_eq_indexed :
    nativeKernel (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms)
      ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
        (complexConjugate ell index z) = canonicalIndexedKernel z ell index := by
  unfold nativeKernel
  rw [canonical_guarded_proposal_actual zeta ell terms primitive index z accepted]
  rfl

variable (large : 2<ell)

include large

theorem canonical_guarded_kernel_is_cyclic :
    ∃ P : (shortCurve (canonicalA (jFunction z)) (canonicalB (jFunction z))).Point,
      addOrderOf P=ell ∧
      nativeKernel (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms)
        ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
          (complexConjugate ell index z) = cyclicKernel Point.xCoord P ((ell-1)/2) := by
  obtain ⟨fourNZ, sixNZ⟩ := canonical_guards_force_source_forms _ ell _ z _ accepted
  rw [canonical_guarded_kernel_eq_indexed zeta ell terms primitive index z accepted]
  exact canonical_indexed_kernel_is_cyclic z ell large index fourNZ sixNZ

theorem canonical_guarded_kernel_divides :
    nativeKernel (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms)
      ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
        (complexConjugate ell index z) ∣
      (SchoofTorsionRing.shortCurve (canonicalA (jFunction z)) (canonicalB (jFunction z))).preΨ (ell:Int) := by
  obtain ⟨fourNZ, sixNZ⟩ := canonical_guards_force_source_forms _ ell _ z _ accepted
  rw [canonical_guarded_kernel_eq_indexed zeta ell terms primitive index z accepted]
  exact canonical_indexed_kernel_divides z ell large index fourNZ sixNZ

theorem canonical_guarded_kernel_closed
    (Q : (shortCurve (canonicalA (jFunction z)) (canonicalB (jFunction z))).Point)
    (nonzero : Q≠0)
    (root : (nativeKernel (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms)
      ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
        (complexConjugate ell index z)).eval (Point.xCoord Q)=0) :
    ell • Q=0 ∧ ∀ i : Fin ((ell-1)/2),
      (nativeKernel (RingHom.id ℂ) (SEAEtaGeneratedRelation59.relation zeta ell terms)
        ell (SEAEtaParameters.sourceS ell) (canonicalA (jFunction z)) (canonicalB (jFunction z))
          (complexConjugate ell index z)).eval (Point.xCoord (halfPoint Q ((ell-1)/2) i))=0 := by
  obtain ⟨fourNZ, sixNZ⟩ := canonical_guards_force_source_forms _ ell _ z _ accepted
  rw [canonical_guarded_kernel_eq_indexed zeta ell terms primitive index z accepted] at root ⊢
  exact ⟨canonical_indexed_kernel_annihilates z ell large index fourNZ sixNZ Q nonzero root,
    canonical_indexed_kernel_closed z ell large index fourNZ sixNZ Q nonzero root⟩

end Actual

end Cryptopals.SEACanonicalAcceptedKernel59
