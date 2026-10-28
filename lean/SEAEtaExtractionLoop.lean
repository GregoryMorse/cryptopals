import SEAEtaExtractionWork

set_option autoImplicit false

/-! The complete descending-degree control stream.  Coefficients are
indexed by visited shift internally, then read at weight-degree for the
host's low-first row.  Each pivot is saved before its degree is eliminated. -/
namespace Cryptopals.SEAEtaExtractionLoop

open SEASeriesReductionWork SchoofCrtStepWork

def signedDegree (weight shift : Nat) : Int := (weight : Int)-(shift : Int)

def controls (weight shift : Nat) : Nat :=
  charge (signedDegree weight shift) 0+charge weight (signedDegree weight shift)+
    charge (signedDegree weight shift) 1+9

def finalControls : Nat := charge (-1) 0+1

structure Report where
  residual : Nat→Int
  coeff : Nat→Int
  work : Nat
  updates : Nat

def run (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int) (precision weight : Nat) : Nat→Report
  | 0 => ⟨target,fun _ => 0,0,0⟩
  | shift+1 =>
      let before := run context target basis precision weight shift
      let pivot := before.residual shift
      let made := SEAEtaExtractionWork.compute context before.residual (basis (weight-shift)) precision shift
      ⟨made.residual,Function.update before.coeff shift pivot,
        before.work+made.work+controls weight shift+pivot.natAbs.size+3,
        before.updates+made.updates⟩

def row (report : Report) (weight degree : Nat) : Int := report.coeff (weight-degree)
def values (report : Report) (weight : Nat) : List Int := List.ofFn (fun d : Fin (weight+1) => row report weight d)
def residualValues (report : Report) (precision : Nat) : List Int := List.ofFn (fun n : Fin precision => report.residual n)

theorem degree_cast (weight shift : Nat) (entered : shift ≤ weight) :
    signedDegree weight shift=(weight-shift : Nat) := by unfold signedDegree; omega

theorem source_shift (weight shift : Nat) : (weight : Int)-signedDegree weight shift=(shift : Int) := by
  unfold signedDegree
  omega

theorem degree_advance (weight shift : Nat) : signedDegree weight shift-1=signedDegree weight (shift+1) := by
  unfold signedDegree
  omega

theorem final_degree (weight : Nat) : signedDegree weight (weight+1)= -1 := by unfold signedDegree; omega

theorem source_guard (weight shift : Nat) : 0 ≤ signedDegree weight shift ↔ shift ≤ weight := by unfold signedDegree; omega

theorem native_domain (precision weight steps limit : Nat) (room : 1 ≤ limit)
    (allocated : precision ≤ limit) (enough : weight<precision) (reached : steps ≤ weight+1) :
    -1 ≤ signedDegree weight steps ∧ signedDegree weight steps ≤ (limit : Int) ∧
    weight+1 ≤ limit ∧ steps ≤ limit ∧ precision-steps ≤ limit := by
  unfold signedDegree
  omega

theorem initial_residual (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int) (precision weight : Nat) :
    (run context target basis precision weight 0).residual=target := rfl

theorem new_pivot (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int) (precision weight shift : Nat) :
    (run context target basis precision weight (shift+1)).coeff shift=
      (run context target basis precision weight shift).residual shift := by
  simp only [run,Function.update_self]

theorem coeff_stable (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight steps n : Nat) (different : n≠steps) :
    (run context target basis precision weight (steps+1)).coeff n=
      (run context target basis precision weight steps).coeff n := by
  simp only [run,Function.update_of_ne different]

theorem future_zero (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight steps n : Nat) (future : steps ≤ n) :
    (run context target basis precision weight steps).coeff n=0 := by
  induction steps with
  | zero => rfl
  | succ steps ih =>
      rw [coeff_stable context target basis precision weight steps n (by omega)]
      exact ih (by omega)

theorem source_row_write (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight shift degree : Nat) (entered : shift ≤ weight) (inside : degree ≤ weight) :
    row (run context target basis precision weight (shift+1)) weight degree=
      if degree=weight-shift then (run context target basis precision weight shift).residual shift
        else row (run context target basis precision weight shift) weight degree := by
  by_cases equal : degree=weight-shift
  · have index : weight-degree=shift := by omega
    rw [ite_eq_left equal]
    change (run context target basis precision weight (shift+1)).coeff (weight-degree)=_
    rw [index,new_pivot]
  · have different : weight-degree≠shift := by omega
    rw [ite_eq_right equal]
    exact coeff_stable context target basis precision weight shift (weight-degree) different

theorem row_length (report : Report) (weight : Nat) : (values report weight).length=weight+1 := List.length_ofFn

theorem row_coefficient (report : Report) (weight degree : Nat) (inside : degree ≤ weight) :
    (values report weight).getD degree 0=row report weight degree := by
  rw [List.getD_eq_getElem _ _ (by rw [row_length]; omega)]
  exact List.getElem_ofFn _

theorem residual_length (report : Report) (precision : Nat) : (residualValues report precision).length=precision := List.length_ofFn

theorem residual_coefficient (report : Report) (precision n : Nat) (inside : n<precision) :
    (residualValues report precision).getD n 0=report.residual n := by
  rw [List.getD_eq_getElem _ _ (by rw [residual_length]; exact inside)]
  exact List.getElem_ofFn _

theorem updates_exact (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight steps : Nat) :
    (run context target basis precision weight steps).updates=∑ k∈Finset.range steps,(precision-k) := by
  induction steps with
  | zero => simp only [run,Finset.range_zero,Finset.sum_empty]
  | succ steps ih => simp only [run,SEAEtaExtractionWork.exact_updates,ih,Finset.sum_range_succ]

theorem triangular_updates (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight steps : Nat) (reached : steps ≤ precision) :
    2*(run context target basis precision weight steps).updates+steps*(steps-1)=2*steps*precision := by
  induction steps with
  | zero => simp only [run,Nat.mul_zero,Nat.zero_mul,Nat.add_zero]
  | succ steps ih =>
      have previous := ih (by omega)
      have subtraction : precision-steps+steps=precision := by omega
      simp only [run,SEAEtaExtractionWork.exact_updates]
      have decrement : steps+1-1=steps := by omega
      rw [decrement]
      have triangle : steps*(steps-1)+2*steps=(steps+1)*steps := by
        by_cases zero : steps=0
        · simp only [zero,Nat.zero_mul,Nat.mul_zero,Nat.add_zero]
        · have pred : steps-1+1=steps := by omega
          calc
            steps*(steps-1)+2*steps=steps*((steps-1)+1)+steps := by ring
            _=steps*steps+steps := by rw [pred]
            _=(steps+1)*steps := by ring
      nlinarith [triangle]

theorem pole_cells_cleared (context : Context) (target : Nat→Int) (basis : Nat→Nat→Int)
    (precision weight steps : Nat) (enough : weight<precision) (reached : steps ≤ weight+1)
    (heads : ∀ degree ≤ weight,basis degree 0=1) :
    ∀ n<steps,(run context target basis precision weight steps).residual n=0 := by
  induction steps with
  | zero => intro n impossible; omega
  | succ steps ih =>
      intro n inside
      have valid : steps<precision := by omega
      by_cases earlier : n<steps
      · change (SEAEtaExtractionWork.compute context _ _ precision steps).residual n=0
        rw [SEAEtaExtractionWork.earlier_cells_unchanged context _ _ precision steps n earlier]
        exact ih (by omega) n earlier
      · have same : n=steps := by omega
        subst n
        exact SEAEtaExtractionWork.saved_pivot_clears context _ _ precision steps valid
          (heads (weight-steps) (Nat.sub_le _ _))

end Cryptopals.SEAEtaExtractionLoop
