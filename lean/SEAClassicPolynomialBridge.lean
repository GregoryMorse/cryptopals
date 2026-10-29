import SEAClassicRawSemantics
import SEAClassicFieldProgram

set_option autoImplicit false
set_option maxHeartbeats 1800000

/-! The actual sparse integer matrix has the paper's mixed derivative
convention over every commutative ring. These finite polynomial facts do
not import the unrelated tangent-operation cost graph. -/
namespace Cryptopals.SEAClassicPolynomialBridge

open MvPolynomial

variable {R S : Type*} [CommRing R] [CommRing S]

private theorem derivatives_commute (P : MvPolynomial (Fin 2) R) (i j : Fin 2) :
    pderiv i (pderiv j P)=pderiv j (pderiv i P) := by
  induction P using MvPolynomial.induction_on with
  | C coefficient => simp
  | add P Q hp hq => simp [hp,hq]
  | mul_X P n hp =>
    simp only [pderiv_mul,map_add,pderiv_X,Pi.single_apply]
    split_ifs <;> simp_all

private theorem mixed_order (P : MvPolynomial (Fin 2) R) (dx dy : Nat) :
    SEAElkiesPartialSemantics.mixed dx dy P=(pderiv 0)^[dx] ((pderiv 1)^[dy] P) := by
  have commute : Function.Commute (pderiv (R:=R) (0 : Fin 2)) (pderiv (R:=R) (1 : Fin 2)) :=
    fun Q => derivatives_commute Q 0 1
  exact ((commute.iterate_iterate dx dy) P).symm

private theorem map_iterate (f : R →+* S) (P : MvPolynomial (Fin 2) R) (i : Fin 2) (n : Nat) :
    (pderiv i)^[n] (MvPolynomial.map f P)=MvPolynomial.map f ((pderiv i)^[n] P) := by
  induction n with
  | zero => rfl
  | succ n ih => rw [Function.iterate_succ_apply',Function.iterate_succ_apply',ih,pderiv_map]

private theorem map_mixed (f : R →+* S) (P : MvPolynomial (Fin 2) R) (dx dy : Nat) :
    SEAElkiesPartialSemantics.mixed dx dy (MvPolynomial.map f P)=
      MvPolynomial.map f (SEAElkiesPartialSemantics.mixed dx dy P) := by
  unfold SEAElkiesPartialSemantics.mixed
  rw [map_iterate,map_iterate]

private theorem map_sparse (f : R →+* S) (coefficients : Int →+* R) (cells : List SEAElkiesPartialStream.Cell) :
    MvPolynomial.map f (SEAElkiesPartialSemantics.polynomial coefficients cells)=
      SEAElkiesPartialSemantics.polynomial (f.comp coefficients) cells := by
  induction cells with
  | nil => exact map_zero _
  | cons cell rest ih =>
    simp only [SEAElkiesPartialSemantics.polynomial,map_add,ih,SEAEtaSparsePartials59.term,
      map_mul,map_pow,MvPolynomial.map_C,MvPolynomial.map_X,RingHom.comp_apply]

noncomputable def relation (input : List (List Int)) : MvPolynomial (Fin 2) Int :=
  SEAElkiesPartialSemantics.polynomial (RingHom.id Int) (SEAElkiesPartialLayout.cells 0 input)

noncomputable def matrixPartial (input : List (List Int)) (x y : R) (dx dy : Nat) : R :=
  SEAEtaSparsePartials59.evalAt (SEAElkiesPartialSemantics.mixed dx dy
    (SEAElkiesPartialSemantics.polynomial (Int.castRingHom R) (SEAElkiesPartialLayout.cells 0 input))) x y

theorem matrix_partial (input : List (List Int)) (x y : R) (dx dy : Nat) :
    matrixPartial input x y dx dy=MvPolynomial.eval₂ (Int.castRingHom R) (fun i => if i=0 then x else y)
      ((pderiv 0)^[dx] ((pderiv 1)^[dy] (relation input))) := by
  have mapped : SEAElkiesPartialSemantics.polynomial (Int.castRingHom R) (SEAElkiesPartialLayout.cells 0 input)=
      MvPolynomial.map (Int.castRingHom R) (relation input) :=
    (map_sparse (Int.castRingHom R) (RingHom.id Int) _).symm
  unfold matrixPartial
  rw [mapped,map_mixed,mixed_order]
  unfold SEAEtaSparsePartials59.evalAt
  exact (MvPolynomial.eval₂_eq_eval_map _ _ _).symm

theorem raw_operation (p : Nat) [Fact (Nat.Prime p)] (input : List (List Int)) :
    SEAClassicRawSemantics.mathematical p input=
      SEAClassicFieldProgram.operation (matrixPartial (R:=ZMod p) input) := by
  funext operation left right
  cases operation <;> rfl

theorem paper_arithmetic {F : Type} [Field F] (input : List (List Int)) :
    SEAClassicFieldProgram.paper (matrixPartial (R:=F) input)=
      SEAElkiesProposalProgram59.fieldArithmetic (Int.castRingHom F) (relation input) := by
  unfold SEAClassicFieldProgram.paper SEAElkiesProposalProgram59.fieldArithmetic
  congr 1
  funext x y dx dy
  exact matrix_partial input x y dx dy

end Cryptopals.SEAClassicPolynomialBridge
