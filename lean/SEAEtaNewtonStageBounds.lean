import SEAEtaNewtonGeneration

set_option autoImplicit false

/-! Complete generated product and accumulation bounds. Every product is
computed from its original source row and reached coefficient row. The
prepared-product height contract and all preparation fees are discharged
here, leaving no supplied product values, fees or intermediate heights. -/
namespace Cryptopals.SEAEtaNewtonStageBounds

open SEASeriesReductionWork SEAEtaNewtonLayout SEAEtaNewtonGeneration

theorem one_domain (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i j : Nat)
    (domain : Domain config) (stage : i ≤ config.stages) (within : j ≤ i) :
    shift route config i j+(one context route config sums previous i j).values.length=target route config i := by
  have shape := retained_domain route config i j domain stage within
  simpa only [one,SEASeriesMultiplyWork.result_length] using shape.2.2

theorem one_bounds (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i j : Nat)
    (domain : Domain config) (stage : i ≤ config.stages) (positive : 0 < j) (within : j ≤ i)
    (hs : SourcesBounded context config sums) (hc : HistoryBounded context config previous i) :
    Bounded (one context route config sums previous i j).values (productBits context config i) := by
  have source := hs j positive (by omega)
  have prior := hc (i-j) (previous_index i j positive within)
  have fits := (retained_domain route config i j domain stage within).2.1
  cases mode : context.modulus with
  | none =>
      simp only [sourceBits,coefficientBits,mode] at source prior
      have bound := SEAEtaNewtonHeights.integer_product_bounds context (sums j) (previous (i-j))
        config.sourceBits config.precision config.stages i j (retained route config i j) mode fits source prior
      have compact := SEAEtaNewtonHeights.term_height config.sourceBits config.precision config.stages i j positive within
      intro value member
      have height := bound value member
      simpa only [productBits,mode] using height.trans compact
  | some p =>
      simp only [sourceBits,coefficientBits,mode] at source prior
      have bound := SEASeriesMultiplyWork.result_bounds context (sums j) (previous (i-j)) p.size p.size
        (retained route config i j) source prior
      simpa only [one,outputBits,productBits,mode] using bound

theorem prepared_bounds (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start : Nat)
    (domain : Domain config) (stage : i ≤ config.stages) (positive : 0 < start)
    (range : start+count ≤ i+1) (hs : SourcesBounded context config sums) (hc : HistoryBounded context config previous i) :
    SEAEtaNewtonProducts.InputsBounded (prepare context route config sums previous i count start).products
      (target route config i) (productBits context config i) := by
  intro entry member
  obtain ⟨j,lo,hi,equal⟩ := prepared_member context route config sums previous i count start entry member
  subst entry
  have within : j ≤ i := by omega
  refine ⟨?_,?_⟩
  · exact (one_domain context route config sums previous i j domain stage within).le
  · exact one_bounds context route config sums previous i j domain stage (by omega) within hs hc

theorem cells_bound (route : Route) (config : Config) (i count start : Nat) :
    cellCount route config i count start ≤ count*target route config i := by
  induction count generalizing start with
  | zero => simp only [cellCount,Nat.zero_mul,le_refl]
  | succ count ih =>
      have first : retained route config i start ≤ target route config i := Nat.sub_le _ _
      have later := ih (start+1)
      simp only [cellCount,Nat.add_mul,Nat.one_mul]
      omega

def accumulationBudget (context : Context) (route : Route) (config : Config) (i count start : Nat) : Nat :=
  cellCount route config i count start*(SEAEtaNewtonSum.stepBudget (totalBits context config i)+
    SEAEtaNewtonWrite.controlBudget (target route config i))+
    count*(SEAEtaNewtonWrite.finalBudget (target route config i)+8)+1+2*target route config i+4

theorem complete_source_cost (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start : Nat)
    (domain : Domain config) (stage : i ≤ config.stages) (positive : 0 < start)
    (range : start+count ≤ i+1) (hs : SourcesBounded context config sums) (hc : HistoryBounded context config previous i) :
    (source context route config sums previous i count start (fun _ => 0)).work+2*target route config i+4 ≤
      budget context route config i count start+accumulationBudget context route config i count start := by
  have prepared := complete_preparation_cost context route config sums previous i count start domain stage positive range hs hc
  have bounded := prepared_bounds context route config sums previous i count start domain stage positive range hs hc
  have fits : (prepare context route config sums previous i count start).products.length ≤ config.stages := by
    rw [prepared_length]
    omega
  have accumulated := SEAEtaNewtonProducts.complete_cost (prepare context route config sums previous i count start).products
    (target route config i) (productBits context config i) config.stages fits bounded
  simp only [SEAEtaNewtonProducts.compute,SEAEtaNewtonProducts.entryBudget,SEAEtaNewtonProducts.budget,
    prepared_cells,prepared_length] at accumulated
  have coupled := source_cost_coupling context route config sums previous i count start (fun _ => 0)
  dsimp only [accumulationBudget,totalBits]
  omega

theorem source_state_bits (context : Context) (route : Route) (config : Config)
    (sums previous : Nat→List Int) (i count start n : Nat)
    (domain : Domain config) (stage : i ≤ config.stages) (positive : 0 < start)
    (range : start+count ≤ i+1) (hs : SourcesBounded context config sums) (hc : HistoryBounded context config previous i) :
    ((source context route config sums previous i count start (fun _ => 0)).state n).natAbs.size ≤ totalBits context config i := by
  rw [source_state_coupling]
  have bounded := prepared_bounds context route config sums previous i count start domain stage positive range hs hc
  have fits : (prepare context route config sums previous i count start).products.length ≤ config.stages := by
    rw [prepared_length]
    omega
  have result := SEAEtaNewtonProducts.complete_prefix_bits (prepare context route config sums previous i count start).products
    (target route config i) (productBits context config i) config.stages
    (prepare context route config sums previous i count start).products.length n fits bounded
  simpa only [List.take_length,totalBits] using result

def flat (state : Nat→Int) (length : Nat) : List Int := List.ofFn (fun n : Fin length => state n)

theorem flat_length (state : Nat→Int) (length : Nat) : (flat state length).length=length := List.length_ofFn

theorem flat_coefficient (state : Nat→Int) (length n : Nat) (inside : n < length) :
    (flat state length).getD n 0=state n := by
  rw [List.getD_eq_getElem _ _ (by rw [flat_length]; exact inside)]
  exact List.getElem_ofFn _

theorem flat_bounds (state : Nat→Int) (length bits : Nat) (bounded : ∀ n < length,(state n).natAbs.size ≤ bits) :
    Bounded (flat state length) bits := by
  intro value member
  obtain ⟨n,rfl⟩ := List.mem_ofFn.mp member
  exact bounded n n.isLt

end Cryptopals.SEAEtaNewtonStageBounds
