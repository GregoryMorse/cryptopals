import SEAThreeEtaActualIsogeny
import SEAThreeTateCandidateIsogeny

set_option autoImplicit false
set_option linter.style.haveILetI false

/-! Every noncuspidal level-three eta root supplies an isogeny from
its specified source curve to the explicit integral Tate target. -/
namespace Cryptopals.SEAThreeEtaCandidateIsogeny

open Cryptopals.SEAThreeEtaParameter
open Cryptopals.SEAThreeTateCurve
open Cryptopals.SEAThreeEtaActualIsogeny
open Cryptopals.SEAThreeTateCandidateIsogeny
open TauCeti

theorem eta_root_has_explicit_target_isogeny
    {F : Type*} [Field F] [IsAlgClosed F] [DecidableEq F]
    (E : WeierstrassCurve F) [E.IsElliptic]
    (h : F) (root : (relationFiber E.j).eval h = 0)
    (denominators : ∀ i < 7, ((i + 1 : Nat) : F) ≠ 0) :
    ∃ t : F, ∃ discriminant : t ^ 3 - 27 ≠ 0,
      t ^ 3 = h + 27 ∧
      tateQuotientCandidateJ t discriminant = quotientJ h ∧
      ∃ phi : Isogeny E.toAffine
        (tateQuotientCandidate t).toAffine,
        phi.degree = 3 ∧ phi.inseparableDegree = 1 := by
  have two : (2 : F) ≠ 0 := by
    simpa using denominators 1 (by decide)
  have three : (3 : F) ≠ 0 := by
    simpa using denominators 2 (by decide)
  have constant : (729 : F) ≠ 0 := by
    have power : (729 : F) = 3 ^ 6 := by norm_num
    rw [power]
    exact pow_ne_zero 6 three
  have nonzero := eta_fiber_root_nonzero h E.j constant root
  obtain ⟨t, cube, C, hE⟩ :=
    eta_root_tate_change_with_cube E h constant root
  have discriminant : t ^ 3 - 27 ≠ 0 := by
    rw [cube]
    simpa using nonzero
  have targetJ : tateQuotientCandidateJ t discriminant =
      quotientJ h :=
    tate_quotient_candidate_j_eq_quotientJ t h cube nonzero
  obtain ⟨phiTate, degreeTate, separableTate⟩ :=
    tate_has_actual_candidate_isogeny t two three discriminant denominators
  have hEaff : C • (tateCurve t).toAffine = E.toAffine :=
    congrArg WeierstrassCurve.toAffine hE
  have hInv : C⁻¹ • E.toAffine = (tateCurve t).toAffine := by
    rw [← hEaff, inv_smul_smul]
  let isoE : Isogeny E.toAffine (tateCurve t).toAffine :=
    Isogeny.variableChangeIsogeny C⁻¹ hInv
  let phi := phiTate.comp isoE
  refine ⟨t, discriminant, cube, targetJ, phi, ?_, ?_⟩
  · rw [Isogeny.degree_comp, degreeTate,
      Isogeny.degree_variableChangeIsogeny, Nat.mul_one]
  · have isoInsep : isoE.inseparableDegree = 1 := by
      have product := isoE.separableDegree_mul_inseparableDegree
      rw [Isogeny.degree_variableChangeIsogeny] at product
      exact Nat.eq_one_of_mul_eq_one_left product
    rw [Isogeny.inseparableDegree_comp,
      separableTate, isoInsep, one_mul]

end Cryptopals.SEAThreeEtaCandidateIsogeny
