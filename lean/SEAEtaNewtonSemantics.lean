import SEAEtaNewtonStage
import SEASeriesStreams

set_option autoImplicit false

/-! Independent mathematical Newton totals and recurrence-based recovery.
The target recurrence is an algebraic norm identity, not a statement that
the runtime accepted. Integer exactness and composite-ring cancellation
are derived for the actual generated totals and eager division outputs. -/
namespace Cryptopals.SEAEtaNewtonSemantics

open SEASeriesReductionWork SEASeriesStreams SEAEtaNewtonLayout SEAEtaNewtonGeneration SEAEtaNewtonStageBounds

variable {R : Type*} [CommRing R]

def term (route : Route) (config : Config) (sums previous : Nat→Nat→R) (i j n : Nat) : R :=
  if shift route config i j ≤ n then
    SEAEtaPhase.convolutionCoefficient (sums j) (previous (i-j)) (n-shift route config i j)
  else 0

def total (route : Route) (config : Config) (sums previous : Nat→Nat→R) (i : Nat) : Nat→Nat→Nat→R
  | 0, _, _ => 0
  | count+1, start, n => term route config sums previous i start n+total route config sums previous i count (start+1) n

def Recurrence (route : Route) (config : Config) (sums targetValues : Nat→Nat→R) (i : Nat) : Prop :=
  ∀ n < target route config i,(i : R)*targetValues i n= -total route config sums targetValues i i 1 n

theorem product_coefficient (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (route : Route) (config : Config) (sums previous : Nat→List Int) (i j n : Nat)
    (inside : n < target route config i) :
    f (SEAEtaNewtonWrite.rowValue (product context route config sums previous i j).values
      (product context route config sums previous i j).shift n)=
      term route config (fun k => stream f (sums k)) (fun k => stream f (previous k)) i j n := by
  by_cases reached : shift route config i j ≤ n
  · have clipped : n-shift route config i j < retained route config i j := by dsimp only [retained]; omega
    change f (SEAEtaNewtonWrite.rowValue (SEASeriesMultiplyWork.multiply context (sums j) (previous (i-j))
      (retained route config i j)).values (shift route config i j) n)=_
    rw [SEAEtaNewtonWrite.rowValue,ite_eq_left reached,
      SEASeriesMultiplyWork.result_coefficient context (sums j) (previous (i-j)) _ _ clipped,
      preserves,SEASeriesMultiplyWork.coefficient_exact]
    simp only [term,reached,↓reduceIte,SEAEtaPhase.convolutionCoefficient,stream,map_sum,map_mul]
  · simp only [product,SEAEtaNewtonWrite.rowValue,term,reached,↓reduceIte,map_zero]

theorem prepared_total (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (route : Route) (config : Config) (sums previous : Nat→List Int) (i count start n : Nat)
    (inside : n < target route config i) :
    f ((SEAEtaNewtonProducts.column (prepare context route config sums previous i count start).products n).sum)=
      total route config (fun k => stream f (sums k)) (fun k => stream f (previous k)) i count start n := by
  induction count generalizing start with
  | zero => simp only [prepare,SEAEtaNewtonProducts.column,List.map_nil,List.sum_nil,map_zero,total]
  | succ count ih =>
      change f (SEAEtaNewtonWrite.rowValue (product context route config sums previous i start).values
        (product context route config sums previous i start).shift n+
        (SEAEtaNewtonProducts.column (prepare context route config sums previous i count (start+1)).products n).sum)=_
      rw [map_add,product_coefficient f context preserves route config sums previous i start n inside,ih]
      rfl

theorem source_total (f : Int→+*R) (context : Context)
    (preserves : ∀ value,f (normalize context value)=f value)
    (route : Route) (config : Config) (sums previous : Nat→List Int) (i count start n : Nat)
    (inside : n < target route config i) :
    f ((source context route config sums previous i count start (fun _ => 0)).state n)=
      total route config (fun k => stream f (sums k)) (fun k => stream f (previous k)) i count start n := by
  rw [source_state_coupling,SEAEtaNewtonProducts.source_state]
  simpa only [zero_add] using prepared_total f context preserves route config sums previous i count start n inside

theorem total_history_congr (route : Route) (config : Config) (sums left right : Nat→Nat→R)
    (i count start n : Nat) (positive : 0 < start) (range : start+count ≤ i+1)
    (earlier : ∀ k < i,left k=right k) :
    total route config sums left i count start n=total route config sums right i count start n := by
  induction count generalizing start with
  | zero => rfl
  | succ count ih =>
      have same := earlier (i-start) (by omega)
      have later := ih (start+1) (by omega) (by omega)
      simp only [total,term,same,later]

theorem integer_cell (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int)
    (targetValues : Nat→Nat→Int) (i n : Nat) (mode : context.modulus=none) (positive : 0 < i)
    (inside : n < target route config i)
    (earlier : ∀ k < i,stream (RingHom.id Int) (previous k)=targetValues k)
    (recurrence : Recurrence route config (fun k => stream (RingHom.id Int) (sums k)) targetValues i) :
    SEASeriesDivisionWork.compute context (-((source context route config sums previous i i 1 (fun _ => 0)).state n)) i=
      some (targetValues i n) := by
  have generated := source_total (RingHom.id Int) context (integer_normalization context mode) route config sums previous i i 1 n inside
  rw [total_history_congr route config _ _ targetValues i i 1 n (by omega) (by omega) earlier] at generated
  have norm := recurrence n inside
  have law : -((source context route config sums previous i i 1 (fun _ => 0)).state n)=(i : Int)*targetValues i n := by
    rw [show (source context route config sums previous i i 1 (fun _ => 0)).state n=
      total route config (fun k => stream (RingHom.id Int) (sums k)) targetValues i i 1 n from generated]
    exact norm.symm
  apply (SEASeriesDivisionWork.integer_returned context _ i _ mode).mpr
  rw [law]
  refine ⟨⟨targetValues i n,rfl⟩,?_⟩
  exact (Int.mul_ediv_cancel_left (targetValues i n) (by omega : (i : Int)≠0)).symm

theorem integer_stage (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int)
    (targetValues : Nat→Nat→Int) (i : Nat) (mode : context.modulus=none) (positive : 0 < i)
    (earlier : ∀ k < i,stream (RingHom.id Int) (previous k)=targetValues k)
    (recurrence : Recurrence route config (fun k => stream (RingHom.id Int) (sums k)) targetValues i) :
    (SEAEtaNewtonStage.compute context route config sums previous i).failure=none ∧
      (SEAEtaNewtonStage.compute context route config sums previous i).values=flat (targetValues i) (target route config i) := by
  let made := source context route config sums previous i i 1 (fun _ => 0)
  let totals := flat made.state (target route config i)
  let answer : Int→Int := fun value => (-value)/(i : Int)
  have correct : ∀ value∈totals,SEASeriesDivisionWork.compute context (-value) i=some (answer value) := by
    intro value member
    obtain ⟨n,rfl⟩ := List.mem_ofFn.mp member
    have cell := integer_cell context route config sums previous targetValues i n mode positive n.isLt earlier recurrence
    have quotient := ((SEASeriesDivisionWork.integer_returned context _ i _ mode).mp cell).2
    exact cell.trans (congrArg some quotient)
  obtain ⟨accepted,values⟩ := SEAEtaNewtonDivision.specified_answers context totals totals.length i 0 answer correct
  change (SEAEtaNewtonDivision.run context totals.length i totals 0).failure=none ∧
    (SEAEtaNewtonDivision.run context totals.length i totals 0).values=_
  refine ⟨accepted,values.trans ?_⟩
  change (List.ofFn (fun n : Fin (target route config i) => made.state n)).map answer=_
  rw [List.map_ofFn]
  apply congrArg List.ofFn
  funext n
  have cell := integer_cell context route config sums previous targetValues i n mode positive n.isLt earlier recurrence
  exact ((SEASeriesDivisionWork.integer_returned context _ i _ mode).mp cell).2.symm

theorem division_emitted_cell (context : Context) (values : List Int) (capacity divisor start n : Nat)
    (inside : n < (SEAEtaNewtonDivision.run context capacity divisor values start).values.length) :
    SEASeriesDivisionWork.compute context (-(values.getD n 0)) divisor=
      some ((SEAEtaNewtonDivision.run context capacity divisor values start).values.getD n 0) := by
  induction values generalizing start n with
  | nil => simp only [SEAEtaNewtonDivision.run,List.length_nil] at inside; omega
  | cons value rest ih =>
      cases result : SEASeriesDivisionWork.compute context (-value) divisor with
      | none => simp only [SEAEtaNewtonDivision.run,result,List.length_nil] at inside; omega
      | some answer =>
          cases n with
          | zero => simp only [SEAEtaNewtonDivision.run,result,List.getD_cons_zero]
          | succ n =>
              have tail : n < (SEAEtaNewtonDivision.run context capacity divisor rest (start+1)).values.length := by
                simp only [SEAEtaNewtonDivision.run,result,List.length_cons] at inside
                omega
              simpa only [SEAEtaNewtonDivision.run,result,List.getD_cons_succ] using ih (start+1) n tail

theorem composite_stage (context : Context) (route : Route) (config : Config) (sums previous : Nat→List Int)
    (i p : Nat) (targetValues : Nat→Nat→ZMod p) (mode : context.modulus=some p) (unit : i.Coprime p)
    (earlier : ∀ k < i,stream (Int.castRingHom (ZMod p)) (previous k)=targetValues k)
    (recurrence : Recurrence route config (fun k => stream (Int.castRingHom (ZMod p)) (sums k)) targetValues i) :
    (SEAEtaNewtonStage.compute context route config sums previous i).failure=none ∧
      ∀ n < target route config i,
        ((SEAEtaNewtonStage.compute context route config sums previous i).values.getD n 0 : ZMod p)=targetValues i n := by
  have accepted := SEAEtaNewtonStage.composite_acceptance context route config sums previous i p mode unit
  refine ⟨accepted,?_⟩
  intro n inside
  have length := (SEAEtaNewtonStage.successful_counts context route config sums previous i accepted).2
  let made := source context route config sums previous i i 1 (fun _ => 0)
  let totals := flat made.state (target route config i)
  have returned := division_emitted_cell context totals totals.length i 0 n (by change n < (SEAEtaNewtonStage.compute context route config sums previous i).values.length; omega)
  rw [flat_coefficient made.state _ n inside] at returned
  have productLaw := SEASeriesModularDivision.returned_product context (-(made.state n)) i p _ mode
    (by simpa only [SEASeriesDivisionWork.compute,mode] using returned)
  change ((SEAEtaNewtonStage.compute context route config sums previous i).values.getD n 0 : ZMod p)*(i : ZMod p)=
    ((-(made.state n) : Int) : ZMod p) at productLaw
  have generated := source_total (Int.castRingHom (ZMod p)) context (modular_normalization context p mode)
    route config sums previous i i 1 n inside
  rw [total_history_congr route config _ _ targetValues i i 1 n (by omega) (by omega) earlier] at generated
  have norm := recurrence n inside
  have law : ((SEAEtaNewtonStage.compute context route config sums previous i).values.getD n 0 : ZMod p)*(i : ZMod p)=
      (i : ZMod p)*targetValues i n := by
    rw [productLaw]
    simpa only [Int.cast_neg,← generated,Int.coe_castRingHom,made] using norm.symm
  have positive : 0 < p := by have := context.valid p mode; omega
  let factor : ZMod p := (SEASeriesModularDivision.coefficient context.csharp i p : ZMod p)
  have inverse : factor*(i : ZMod p)=1 := SEASeriesModularDivision.coefficient_inverse context.csharp i p positive unit
  calc
    ((SEAEtaNewtonStage.compute context route config sums previous i).values.getD n 0 : ZMod p) =
        (factor*(i : ZMod p))*((SEAEtaNewtonStage.compute context route config sums previous i).values.getD n 0 : ZMod p) := by rw [inverse,one_mul]
    _ = factor*(((SEAEtaNewtonStage.compute context route config sums previous i).values.getD n 0 : ZMod p)*(i : ZMod p)) := by ring
    _ = factor*((i : ZMod p)*targetValues i n) := by rw [law]
    _ = targetValues i n := by rw [← mul_assoc,inverse,one_mul]

end Cryptopals.SEAEtaNewtonSemantics
