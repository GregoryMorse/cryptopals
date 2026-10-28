import SEAEtaNewtonSemantics
import SEAEtaFiniteNewtonLoop

set_option autoImplicit false

/-! The priced source-order totals equal the existing finite norm totals.
Only the final mathematical sum is reindexed. Retained-cell congruence
and ring maps do not assume successful division or read discarded cells. -/
namespace Cryptopals.SEAEtaNewtonTotalBridge

open SEAEtaNewtonLayout SEAEtaNewtonSemantics SEAEtaPhase

variable {R S : Type*} [CommRing R] [CommRing S]

theorem total_fin (route : Route) (config : Config) (sums previous : Nat→Nat→R)
    (i count start n : Nat) :
    total route config sums previous i count start n=
      ∑ k : Fin count,term route config sums previous i (start+k.val) n := by
  induction count generalizing start with
  | zero => simp only [total,Fin.sum_univ_zero]
  | succ count ih =>
      rw [total,ih,Fin.sum_univ_succ]
      simp only [Fin.val_zero,Nat.add_zero,Fin.val_succ]
      congr 1
      apply Finset.sum_congr rfl
      intro k _
      rw [show start+1+k.val=start+(k.val+1) by omega]

theorem total_range (route : Route) (config : Config) (sums previous : Nat→Nat→R)
    (i count start n : Nat) :
    total route config sums previous i count start n=
      ∑ k∈Finset.range count,term route config sums previous i (start+k) n := by
  rw [total_fin,Fin.sum_univ_eq_sum_range
    (fun k : Nat => term route config sums previous i (start+k) n) count]

theorem series_host_total (config : Config) (sums previous : Nat→Nat→R) (i n : Nat)
    (inside : n < config.precision) :
    total .series config sums previous i i 1 n=
      hostNewtonTotal config.ell config.v i config.precision n sums previous := by
  rw [total_range]
  unfold hostNewtonTotal
  apply Finset.sum_congr rfl
  intro j _
  rw [show 1+j=j+1 by omega]
  let amount := SEAEtaNewtonWeights.carry config.ell config.v i (j+1)
  change (if amount ≤ n then
    convolutionCoefficient (sums (j+1)) (previous (i-(j+1))) (n-amount) else 0)=
      if amount ≤ n then convolutionCoefficient
        (finitePrefix (sums (j+1)) (config.precision-amount))
        (finitePrefix (previous (i-(j+1))) (config.precision-amount)) (n-amount) else 0
  by_cases reached : amount ≤ n
  · simp only [reached,↓reduceIte]
    exact (convolution_finite_prefix (sums (j+1)) (previous (i-(j+1)))
      (config.precision-amount) (n-amount) (by omega)).symm
  · simp only [reached,↓reduceIte]

theorem polynomial_fin_total (config : Config) (sums previous : Nat→Nat→R) (i n : Nat) :
    total .polynomial config sums previous i i 1 n=
      ∑ j : Fin i,convolutionCoefficient (previous j) (sums (i-j)) n := by
  rw [total_range,Fin.sum_univ_eq_sum_range
    (fun j : Nat => convolutionCoefficient (previous j) (sums (i-j)) n) i]
  rw [← Finset.sum_range_reflect
    (fun j => convolutionCoefficient (previous j) (sums (i-j)) n) i]
  apply Finset.sum_congr rfl
  intro j member
  have within := Finset.mem_range.mp member
  have first : i-1-j=i-(j+1) := by omega
  have remaining : i-(i-(j+1))=j+1 := by omega
  simp only [term,shift,Nat.zero_le,↓reduceIte,Nat.sub_zero,first,remaining]
  rw [show 1+j=j+1 by omega]
  exact convolution_coefficient_comm _ _ _

theorem convolution_map (f : R→+*S) (left right : Nat→R) (n : Nat) :
    f (convolutionCoefficient left right n)=
      convolutionCoefficient (fun k => f (left k)) (fun k => f (right k)) n := by
  simp only [convolutionCoefficient,map_sum,map_mul]

theorem term_map (f : R→+*S) (route : Route) (config : Config) (sums previous : Nat→Nat→R)
    (i j n : Nat) :
    f (term route config sums previous i j n)=
      term route config (fun a b => f (sums a b)) (fun a b => f (previous a b)) i j n := by
  dsimp only [term]
  split_ifs <;> simp only [convolution_map,map_zero]

theorem total_map (f : R→+*S) (route : Route) (config : Config) (sums previous : Nat→Nat→R)
    (i count start n : Nat) :
    f (total route config sums previous i count start n)=
      total route config (fun a b => f (sums a b)) (fun a b => f (previous a b)) i count start n := by
  induction count generalizing start with
  | zero => exact map_zero f
  | succ count ih => simp only [total,map_add,term_map,ih]

theorem convolution_prefix_congr (left right left' right' : Nat→R) (precision n : Nat)
    (inside : n < precision) (hl : ∀ k < precision,left k=left' k)
    (hr : ∀ k < precision,right k=right' k) :
    convolutionCoefficient left right n=convolutionCoefficient left' right' n := by
  unfold convolutionCoefficient
  apply Finset.sum_congr rfl
  intro k member
  have before := Finset.mem_range.mp member
  rw [hl k (by omega),hr (n-k) (by omega)]

theorem term_prefix_congr (route : Route) (config : Config)
    (sums previous sums' previous' : Nat→Nat→R) (i j n precision : Nat)
    (inside : n < precision) (hs : ∀ k < precision,sums j k=sums' j k)
    (hc : ∀ k < precision,previous (i-j) k=previous' (i-j) k) :
    term route config sums previous i j n=term route config sums' previous' i j n := by
  dsimp only [term]
  split_ifs
  · exact convolution_prefix_congr _ _ _ _ precision _ (by omega) hs hc
  · rfl

theorem total_prefix_congr (route : Route) (config : Config)
    (sums previous sums' previous' : Nat→Nat→R) (i count start n precision : Nat)
    (positive : 0 < start) (range : start+count ≤ i+1) (inside : n < precision)
    (hs : ∀ j,0 < j → j ≤ i → ∀ k < precision,sums j k=sums' j k)
    (hc : ∀ j < i,∀ k < precision,previous j k=previous' j k) :
    total route config sums previous i count start n=total route config sums' previous' i count start n := by
  induction count generalizing start with
  | zero => rfl
  | succ count ih =>
      have first := term_prefix_congr route config sums previous sums' previous' i start n precision inside
        (hs start positive (by omega)) (hc (i-start) (by omega))
      have later := ih (start+1) (by omega) (by omega)
      simp only [total,first,later]

end Cryptopals.SEAEtaNewtonTotalBridge
