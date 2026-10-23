import SEAEtaGeneratedRows59
import SEAOriginalAtkinTrace59

set_option autoImplicit false
set_option maxHeartbeats 2400000

/-! The actual weighted/field/integer relation arrays feed the native
cached Atkin degree controller. Coefficient correctness is no longer an
input. The explicit nonzero denominator-norm domain is still required;
the ordinary host squarefree check alone does not establish this domain. -/
namespace Cryptopals.SEAGeneratedAtkinTrace59

open Polynomial SEAEtaGeneratedRows59 SEAEtaCanonicalModel59
open SEAEtaLocalizedNorm59 SEAActualEtaSourceAtkin59 SEACompiledSourceCurve59
open SEACompiledKernelProduct59
open SEACyclicKernelFrobenius59

noncomputable def sourceJ (p : Nat) [Fact (Nat.Prime p)] (a b : ZMod p) : Int :=
  ((jInvariant a b).val:Int)

theorem source_j_cast (p : Nat) [Fact (Nat.Prime p)] (a b : ZMod p) :
    (sourceJ p a b:ZMod p)=jInvariant a b := by
  simp only [sourceJ,Int.cast_natCast,ZMod.natCast_zmod_val]

theorem generated_original_fiber (p ell terms : Nat)
    [Fact (Nat.Prime p)] [NeZero ell] [Fact (Nat.Prime ell)]
    (admissible : ell+1 < p) (a b : ZMod p) (integerRelation : Bool) :
    SchoofTorsionRing.fromCoefficients (SchoofIntBridge.castCoefficients p
      (generatedCells p ell terms integerRelation (sourceJ p a b)))=
      SEAEtaUniversalNewton59.fiber ell terms (jInvariant a b) := by
  rw [generated_cells_denote_fiber p ell terms admissible,source_j_cast]

theorem generated_fast_order_retains_actual_trace
    (p ell terms : Nat) [Fact (Nat.Prime p)] [DecidableEq (Ω p)]
    [NeZero ell] [Fact (Nat.Prime ell)]
    (large : 2 < ell) (admissible : ell+1 < p) (a b : ZMod p)
    [(SchoofTorsionRing.shortCurve a b).IsElliptic] (aNonzero : a≠0) (bNonzero : b≠0)
    (nonzero : (Polynomial.eval₂RingHom (primeSpecialization p ell admissible) (jInvariant a b))
      (denominatorNorm ell terms) ≠ 0)
    (integerRelation : Bool) (order : Nat)
    (accepted : SEAAtkinDegreeController.fastDegreeModel p ell
      (generatedCells p ell terms integerRelation (sourceJ p a b))=some order) :
    ((SchoofTorsionRing.shortCurve a b).frobeniusTrace:ZMod ell) ∈
      SEAAtkinCandidateScan.candidates ell (Nat.card (ZMod p):ZMod ell) order :=
  SEAOriginalAtkinTrace59.original_fast_order_retains_actual_trace p ell terms large admissible
    a b aNonzero bNonzero nonzero _
    (generated_original_fiber p ell terms admissible a b integerRelation) order accepted

end Cryptopals.SEAGeneratedAtkinTrace59
