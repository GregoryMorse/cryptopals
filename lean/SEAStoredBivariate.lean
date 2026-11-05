import SEAElkiesPartialSemantics
import SEAElkiesPartialLayout
import SEAEtaBivariateNorm59
import SchoofTorsionRing

set_option autoImplicit false
set_option Elab.async false

/-! The actual nested low-first coefficient layout is exactly the
bivariate polynomial seen by the shared sparse partial interpreter.
Zero/empty rows keep their indices. This is a polynomial identity,
not equality only on the finite base field's rational points. -/
namespace Cryptopals.SEAStoredBivariate

open SEAElkiesPartialSemantics SEAElkiesPartialLayout SchoofTorsionRing

variable {R : Type*} [CommRing R]

noncomputable def rowValue (hom : Int→+*R) : List Int→MvPolynomial (Fin 2) R
  | [] => 0
  | coefficient::rest => MvPolynomial.C (hom coefficient)+MvPolynomial.X 1*rowValue hom rest

noncomputable def matrixValue (hom : Int→+*R) : List (List Int)→MvPolynomial (Fin 2) R
  | [] => 0
  | row::rest => rowValue hom row+MvPolynomial.X 0*matrixValue hom rest

noncomputable def nested (hom : Int→+*R) (rows : List (List Int)) : Polynomial (Polynomial R) :=
  fromCoefficients (rows.map (fun row => fromCoefficients (row.map hom)))

theorem polynomial_append (hom : Int→+*R) (left right : List SEAElkiesPartialStream.Cell) :
    polynomial hom (left++right)=polynomial hom left+polynomial hom right := by
  induction left with
  | nil => simp only [List.nil_append,polynomial,zero_add]
  | cons cell rest ih => simp only [List.cons_append,polynomial,ih,add_assoc]

theorem row_cells_value (hom : Int→+*R) (i j : Nat) (row : List Int) :
    polynomial hom (rowCells i j row)=MvPolynomial.X 0^i*MvPolynomial.X 1^j*rowValue hom row := by
  induction row generalizing j with
  | nil => simp only [rowCells,polynomial,rowValue,mul_zero]
  | cons coefficient rest ih =>
      simp only [rowCells,polynomial,SEAEtaSparsePartials59.term,ih,rowValue,pow_succ]
      ring

theorem cells_value (hom : Int→+*R) (i : Nat) (rows : List (List Int)) :
    polynomial hom (cells i rows)=MvPolynomial.X 0^i*matrixValue hom rows := by
  induction rows generalizing i with
  | nil => simp only [cells,polynomial,matrixValue,mul_zero]
  | cons row rest ih =>
      rw [cells,polynomial_append,row_cells_value,ih,matrixValue]
      simp only [pow_zero,_root_.mul_one,pow_succ]
      ring

theorem row_value_eval (hom : Int→+*R) (row : List Int) :
    rowValue hom row=Polynomial.eval₂ MvPolynomial.C (MvPolynomial.X 1) (fromCoefficients (row.map hom)) := by
  induction row with
  | nil => simp only [rowValue,List.map_nil,fromCoefficients_empty,Polynomial.eval₂_zero]
  | cons coefficient rest ih =>
      simp only [rowValue,List.map_cons,fromCoefficients_cons,Polynomial.eval₂_add,Polynomial.eval₂_C,
        Polynomial.eval₂_mul,Polynomial.eval₂_X,ih]

theorem matrix_nested (hom : Int→+*R) (rows : List (List Int)) :
    matrixValue hom rows=SEAEtaBivariateNorm59.asBivariate (nested hom rows) := by
  induction rows with
  | nil => simp only [matrixValue,nested,List.map_nil,fromCoefficients_empty,map_zero]
  | cons row rest ih =>
      change rowValue hom row+MvPolynomial.X 0*matrixValue hom rest=
        SEAEtaBivariateNorm59.asBivariate (fromCoefficients
          (fromCoefficients (row.map hom)::rest.map (fun row => fromCoefficients (row.map hom))))
      rw [fromCoefficients_cons,map_add,map_mul]
      rw [row_value_eval,ih]
      simp only [SEAEtaBivariateNorm59.asBivariate,Polynomial.coe_eval₂RingHom,
        Polynomial.eval₂_C,Polynomial.eval₂_X,nested]

theorem actual_polynomial (hom : Int→+*R) (rows : List (List Int)) :
    polynomial hom (cells 0 rows)=SEAEtaBivariateNorm59.asBivariate (nested hom rows) := by
  rw [cells_value,pow_zero,_root_.one_mul,matrix_nested]

theorem mapped_getD (hom : Int→+*R) (row : List Int) (index : Nat) :
    (row.map hom).getD index 0=hom (row.getD index 0) := by
  induction row generalizing index with
  | nil => simp only [List.map_nil,List.getD_nil,map_zero]
  | cons value rest ih =>
      cases index with
      | zero => rfl
      | succ index => exact ih index

end Cryptopals.SEAStoredBivariate
