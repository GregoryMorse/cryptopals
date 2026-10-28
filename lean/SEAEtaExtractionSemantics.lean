import SEAEtaExtractionLoop
import SEAEtaJExtraction

set_option autoImplicit false

/-! The priced mutable-residual loop refines the existing triangular
extraction, at every retained cell and every source prefix.  No successful
residual check or supplied recovered coefficient is a premise. -/
namespace Cryptopals.SEAEtaExtractionSemantics

open SEASeriesReductionWork SEAEtaExtractionLoop
open SEAEtaJExtraction SEAEtaJTriangular SEAEtaPowerStreams

variable {R : Type*} [CommRing R]

theorem normalized_update (unit coefficients : Nat→R) (weight n shift : Nat) (value : R)
    (fresh : coefficients shift=0) :
    normalizedPolynomialCell unit (Function.update coefficients shift value) weight n=
      normalizedPolynomialCell unit coefficients weight n+
        if shift ≤ n then value*powerStream unit (weight-shift) (n-shift) else 0 := by
  unfold normalizedPolynomialCell
  have pointwise (j : Nat) :
      Function.update coefficients shift value j*powerStream unit (weight-j) (n-j)=
        coefficients j*powerStream unit (weight-j) (n-j)+
          if j=shift then value*powerStream unit (weight-shift) (n-shift) else 0 := by
    by_cases current : j=shift
    · subst j
      simp only [Function.update_self,fresh,zero_mul,ite_true,zero_add]
    · simp only [Function.update_of_ne current,current,ite_false,add_zero]
  simp_rw [pointwise]
  rw [Finset.sum_add_distrib]
  congr 1
  simp

def BasisAgrees (f : Int→+*R) (unit : Nat→R) (basis : Nat→Nat→Int) (precision weight : Nat) : Prop :=
  ∀ degree ≤ weight,∀ n<precision,f (basis degree n)=powerStream unit degree n

theorem prefix_refinement (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (unit : Nat→R) (target : Nat→Int) (basis : Nat→Nat→Int) (precision weight steps : Nat)
    (enough : weight<precision) (reached : steps ≤ weight+1)
    (agrees : BasisAgrees f unit basis precision weight) :
    (fun n => f ((run context target basis precision weight steps).coeff n))=
      extractedPrefix unit (fun n => f (target n)) weight steps ∧
    ∀ n<precision,f ((run context target basis precision weight steps).residual n)=
      f (target n)-normalizedPolynomialCell unit
        (extractedPrefix unit (fun n => f (target n)) weight steps) weight n := by
  induction steps with
  | zero =>
      constructor
      · funext n
        exact map_zero f
      · intro n _
        simp only [run,extractedPrefix,normalizedPolynomialCell,zero_mul,Finset.sum_const_zero,sub_zero]
  | succ steps ih =>
      have previous := ih (by omega)
      have pivot := previous.2 steps (by omega)
      have oldZero := extracted_future_zero unit (fun n => f (target n)) weight steps steps (le_refl _)
      constructor
      · funext n
        by_cases current : n=steps
        · subst n
          rw [new_pivot]
          simpa only [extractedPrefix,Function.update_self] using pivot
        · rw [coeff_stable context target basis precision weight steps n current]
          simpa only [extractedPrefix,Function.update_of_ne current] using congrFun previous.1 n
      · intro n inside
        by_cases earlier : n<steps
        · change f ((SEAEtaExtractionWork.compute context _ _ precision steps).residual n)=_
          rw [SEAEtaExtractionWork.earlier_cells_unchanged context _ _ precision steps n earlier,
            previous.2 n inside,extracted_cell_stable unit (fun n => f (target n)) weight steps n earlier]
        · have visited : steps ≤ n := by omega
          change f (SEAEtaExtractionPrefix.state context _ _ steps (precision-steps) n)=_
          rw [SEAEtaExtractionPrefix.complete_cell context _ _ precision steps n inside visited,preserves]
          simp only [SEAEtaExtractionPrefix.raw,map_sub,map_mul]
          rw [previous.2 n inside,pivot,agrees (weight-steps) (Nat.sub_le _ _) (n-steps) (by omega)]
          change _=f (target n)-normalizedPolynomialCell unit
            (Function.update (extractedPrefix unit (fun n => f (target n)) weight steps) steps
              (f (target steps)-normalizedPolynomialCell unit
                (extractedPrefix unit (fun n => f (target n)) weight steps) weight steps)) weight n
          rw [normalized_update _ _ _ _ _ _ oldZero,ite_eq_left visited]
          ring

theorem coefficient_refinement (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (unit : Nat→R) (target : Nat→Int) (basis : Nat→Nat→Int) (precision weight : Nat)
    (enough : weight<precision) (agrees : BasisAgrees f unit basis precision weight) (n : Nat) :
    f ((run context target basis precision weight (weight+1)).coeff n)=
      extractedPrefix unit (fun k => f (target k)) weight (weight+1) n :=
  congrFun (prefix_refinement f context preserves unit target basis precision weight (weight+1) enough (le_refl _) agrees).1 n

theorem retained_residual_refinement (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (unit : Nat→R) (target : Nat→Int) (basis : Nat→Nat→Int) (precision weight n : Nat)
    (enough : weight<precision) (agrees : BasisAgrees f unit basis precision weight) (inside : n<precision) :
    f ((run context target basis precision weight (weight+1)).residual n)=
      f (target n)-normalizedPolynomialCell unit
        (extractedPrefix unit (fun k => f (target k)) weight (weight+1)) weight n :=
  (prefix_refinement f context preserves unit target basis precision weight (weight+1) enough (le_refl _) agrees).2 n inside

end Cryptopals.SEAEtaExtractionSemantics
