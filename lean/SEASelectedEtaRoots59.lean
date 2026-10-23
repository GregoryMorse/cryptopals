import SEAEtaRootSelection59
import SEAManualSquareRoot59

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! Complete finite native root-selection control flow. Only linear and
quadratic monic gcds are attempted; unsupported degree, nonsquare or
bounded root exhaustion returns an empty list for exact fallback. Every
returned root is a root of the actual generated eta fiber. -/
namespace Cryptopals.SEASelectedEtaRoots59

open Polynomial SchoofTorsionRing SchoofIntBridge
open SEAEtaGeneratedRows59 SEAEtaRootSelection59 SEAManualSquareRoot59

noncomputable def roots (p ell terms budget : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    (integerRelation : Bool) (j : Int) (difference : List Int) : List (ZMod p) :=
  match sourceMonicGcd p (generatedCells p ell terms integerRelation j) difference with
  | [c,one] => if one=1 then [-(c:ZMod p)] else []
  | [c,b,one] => if one=1 then
      match manualRoot p budget ((b:ZMod p)^2-4*(c:ZMod p)) with
      | .ok (some r) => quadraticCandidates (b:ZMod p) (r:ZMod p)
      | _ => []
    else []
  | _ => []

theorem returned_root (p ell terms budget : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    [Fact (Nat.Prime ell)] [NeZero (2:ZMod p)] (large : 2<p) (admissible : ell+1<p)
    (integerRelation : Bool) (j : Int) (difference : List Int) (x : ZMod p)
    (returned : x∈roots p ell terms budget integerRelation j difference) :
    (SEAEtaUniversalNewton59.fiber ell terms (j:ZMod p)).IsRoot x := by
  unfold roots at returned
  generalize fixedEq : sourceMonicGcd p (generatedCells p ell terms integerRelation j) difference=fixed at returned
  match fixed with
  | [] => simp at returned
  | [c] => simp at returned
  | [c,one] =>
    by_cases monic : one=1
    · simp only [monic,ite_true,List.mem_singleton] at returned
      subst x
      exact selected_linear_generated_root p ell terms admissible integerRelation j c difference
        (by simpa only [monic] using fixedEq)
    · simp only [monic,ite_false,List.not_mem_nil] at returned
  | [c,b,one] =>
    by_cases monic : one=1
    · simp only [monic,ite_true] at returned
      cases completed : manualRoot p budget ((b:ZMod p)^2-4*(c:ZMod p)) with
      | error failure => simp only [completed,List.not_mem_nil] at returned
      | ok result =>
        cases result with
        | none => simp only [completed,List.not_mem_nil] at returned
        | some r =>
          simp only [completed] at returned
          exact selected_quadratic_generated_root p ell terms admissible integerRelation j c b difference
            (by simpa only [monic] using fixedEq) (r:ZMod p) x
            (manual_root_sound p large budget _ r completed).1 returned
    · simp only [monic,ite_false,List.not_mem_nil] at returned
  | c::b::one::extra::rest => simp at returned

theorem roots_length_le_two (p ell terms budget : Nat) [Fact (Nat.Prime p)] [NeZero ell]
    (integerRelation : Bool) (j : Int) (difference : List Int) :
    (roots p ell terms budget integerRelation j difference).length≤2 := by
  unfold roots
  generalize sourceMonicGcd p (generatedCells p ell terms integerRelation j) difference=fixed
  match fixed with
  | [] => simp
  | [c] => simp
  | [c,one] =>
    change (if one=1 then [-(c:ZMod p)] else []).length≤2
    split <;> simp
  | [c,b,one] =>
    change (if one=1 then
      match manualRoot p budget ((b:ZMod p)^2-4*(c:ZMod p)) with
      | .ok (some r) => quadraticCandidates (b:ZMod p) (r:ZMod p)
      | _ => []
      else []).length≤2
    split
    · cases manualRoot p budget ((b:ZMod p)^2-4*(c:ZMod p)) with
      | error failure => simp
      | ok result => cases result with
        | none => simp
        | some r => exact quadratic_candidates_bound _ _
    · simp
  | c::b::one::extra::rest => simp

end Cryptopals.SEASelectedEtaRoots59
