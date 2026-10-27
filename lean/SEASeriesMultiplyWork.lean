import SEASeriesDotWork
import SEASeriesReductionWork
import SEAEtaBinaryPower

set_option autoImplicit false

/-! Truncated signed products. Each output cell follows exactly the order
of the host's reached row contributions. Column-local reports conservatively
pay duplicate zero tests; the row/slice controls are separately generated.
All pre-reduction accumulators are bounded from original inputs. -/
namespace Cryptopals.SEASeriesMultiplyWork

open SEASeriesReductionWork

def terms (left right : List Int) (n : Nat) : List (Int×Int) :=
  List.ofFn (fun i : Fin (n+1) => (left.getD i 0,right.getD (n-i) 0))

def coefficient (left right : List Int) (n : Nat) : Int := (SEASeriesDotWork.run (terms left right n) 0).value

def width (leftBits rightBits precision : Nat) : Nat := leftBits+rightBits+precision.size

def rowControls (rightLength precision : Nat) : List Int → Nat → Nat
  | [],_ => 1
  | lead::rest,start =>
      3+(if lead=0 then 0 else 7*min rightLength (precision-start)+1)+
        rowControls rightLength precision rest (start+1)

def controls (left right : List Int) (precision : Nat) : Nat :=
  3*precision+2*(min left.length precision)+rowControls right.length precision (left.take precision) 0+7

def controlBudget (precision : Nat) : Nat := (precision+1)*(7*precision+8)+10

structure Report where
  values : List Int
  work : Nat

def raw (left right : List Int) (precision : Nat) : Report :=
  ⟨List.ofFn (fun n : Fin precision => coefficient left right n),
    (List.ofFn (fun n : Fin precision => (SEASeriesDotWork.run (terms left right n) 0).work)).sum+
      controls left right precision⟩

def rawBudget (leftBits rightBits precision : Nat) : Nat :=
  precision*(precision*SEASeriesDotWork.stepBudget (width leftBits rightBits precision)+1)+controlBudget precision

theorem terms_length (left right : List Int) (n : Nat) : (terms left right n).length=n+1 := List.length_ofFn

theorem terms_bounds (left right : List Int) (leftBits rightBits n : Nat)
    (hl : Bounded left leftBits) (hr : Bounded right rightBits) :
    ∀ pair∈terms left right n, pair.1.natAbs.size≤leftBits ∧ pair.2.natAbs.size≤rightBits := by
  intro pair member
  obtain ⟨i,rfl⟩ := List.mem_ofFn.mp member
  exact ⟨getD_bits left leftBits i hl,getD_bits right rightBits (n-i) hr⟩

theorem coefficient_exact (left right : List Int) (n : Nat) :
    coefficient left right n=SEAEtaPhase.convolutionCoefficient
      (fun i => left.getD i 0) (fun i => right.getD i 0) n := by
  rw [coefficient,SEASeriesDotWork.value_erasure]
  simp only [zero_add,SEASeriesDotWork.total,terms,List.map_ofFn,List.sum_ofFn]
  exact Fin.sum_univ_eq_sum_range (fun i => left.getD i 0*right.getD (n-i) 0) (n+1)

theorem row_pair_indices (leftLength rightLength precision i j : Nat) :
    (i<min leftLength precision ∧ j<min rightLength (precision-i)) ↔
      i<leftLength ∧ j<rightLength ∧ i+j<precision := by omega

theorem coefficient_pair_indices (n i j : Nat) : i+j=n ↔ i≤n ∧ j=n-i := by omega

theorem reached_term (left right : List Int) (precision i j : Nat)
    (hi : i<min left.length precision) (hj : j<min right.length (precision-i)) :
    (terms left right (i+j))[i]'(by rw [terms_length]; omega)=(left[i],right[j]) := by
  have reached := (row_pair_indices left.length right.length precision i j).mp ⟨hi,hj⟩
  simp only [terms,List.getElem_ofFn,show i+j-i=j by omega,
    List.getD_eq_getElem _ _ reached.1,List.getD_eq_getElem _ _ reached.2.1]

theorem coefficient_envelope (left right : List Int) (leftBits rightBits precision n : Nat)
    (hl : Bounded left leftBits) (hr : Bounded right rightBits) (inside : n<precision) :
    SEASeriesDotWork.mass (terms left right n)<2^width leftBits rightBits precision := by
  exact SEASeriesDotWork.uniform_envelope _ leftBits rightBits precision
    (by rw [terms_length]; omega) (terms_bounds left right leftBits rightBits n hl hr)

theorem coefficient_bits (left right : List Int) (leftBits rightBits precision n : Nat)
    (hl : Bounded left leftBits) (hr : Bounded right rightBits) (inside : n<precision) :
    (coefficient left right n).natAbs.size≤width leftBits rightBits precision := by
  have result := SEASeriesDotWork.result_bound (terms left right n) 0
  simp only [Int.natAbs_zero,Nat.zero_add] at result
  have envelope := coefficient_envelope left right leftBits rightBits precision n hl hr inside
  exact Nat.size_le.mpr (by simpa only [coefficient,Int.natAbs_zero,Nat.zero_add] using result.trans_lt envelope)

theorem partial_cell_bits (left right : List Int) (leftBits rightBits precision n prefixCount : Nat)
    (hl : Bounded left leftBits) (hr : Bounded right rightBits) (inside : n<precision) :
    (SEASeriesDotWork.run ((terms left right n).take prefixCount) 0).value.natAbs.size≤
      width leftBits rightBits precision := by
  apply SEASeriesDotWork.prefix_bits _ ((terms left right n).drop prefixCount) 0
  simpa only [List.take_append_drop,Int.natAbs_zero,Nat.zero_add] using
    coefficient_envelope left right leftBits rightBits precision n hl hr inside

theorem coefficient_cost (left right : List Int) (leftBits rightBits precision n : Nat)
    (hl : Bounded left leftBits) (hr : Bounded right rightBits) (inside : n<precision) :
    (SEASeriesDotWork.run (terms left right n) 0).work≤
      precision*SEASeriesDotWork.stepBudget (width leftBits rightBits precision)+1 := by
  have bounded := terms_bounds left right leftBits rightBits n hl hr
  have paid := SEASeriesDotWork.complete_cost (terms left right n) 0 (width leftBits rightBits precision)
    (by intro pair member; have := bounded pair member; unfold width; exact ⟨by omega,by omega⟩)
    (by simpa only [Int.natAbs_zero,Nat.zero_add] using coefficient_envelope left right leftBits rightBits precision n hl hr inside)
  rw [terms_length] at paid
  exact paid.trans (Nat.add_le_add_right (Nat.mul_le_mul_right _ (by omega : n+1≤precision)) _)

theorem row_control_cost (rightLength precision : Nat) (left : List Int) (start : Nat) :
    rowControls rightLength precision left start≤left.length*(7*precision+4)+1 := by
  induction left generalizing start with
  | nil => simp only [rowControls,List.length_nil,Nat.zero_mul,Nat.zero_add,le_refl]
  | cons lead rest ih =>
      have later := ih (start+1)
      have clipped : min rightLength (precision-start)≤precision := (Nat.min_le_right _ _).trans (Nat.sub_le _ _)
      simp only [rowControls,List.length_cons,Nat.add_mul,Nat.one_mul]
      split <;> omega

theorem control_cost (left right : List Int) (precision : Nat) : controls left right precision≤controlBudget precision := by
  have bound := row_control_cost right.length precision (left.take precision) 0
  have clipped : min precision left.length≤precision := Nat.min_le_left _ _
  simp only [List.length_take] at bound
  have scaled := Nat.mul_le_mul_right (7*precision+4) clipped
  have other : min left.length precision≤precision := Nat.min_le_right _ _
  unfold controls controlBudget
  nlinarith

theorem raw_length (left right : List Int) (precision : Nat) : (raw left right precision).values.length=precision := List.length_ofFn

theorem raw_bounds (left right : List Int) (leftBits rightBits precision : Nat)
    (hl : Bounded left leftBits) (hr : Bounded right rightBits) :
    Bounded (raw left right precision).values (width leftBits rightBits precision) := by
  intro value member
  obtain ⟨n,rfl⟩ := List.mem_ofFn.mp member
  exact coefficient_bits left right leftBits rightBits precision n hl hr n.isLt

theorem raw_cost (left right : List Int) (leftBits rightBits precision : Nat)
    (hl : Bounded left leftBits) (hr : Bounded right rightBits) :
    (raw left right precision).work≤rawBudget leftBits rightBits precision := by
  have controls := control_cost left right precision
  have summed := Finset.sum_le_sum (fun n (_ : n∈(Finset.univ : Finset (Fin precision))) =>
    coefficient_cost left right leftBits rightBits precision n hl hr n.isLt)
  simp only [Finset.sum_const,Finset.card_univ,Fintype.card_fin,nsmul_eq_mul] at summed
  simpa only [raw,rawBudget,List.sum_ofFn,Nat.cast_id] using Nat.add_le_add summed controls

def multiply (context : Context) (left right : List Int) (precision : Nat) : Report :=
  let made := raw left right precision
  let reduced := SEASeriesReductionWork.array context made.values
  ⟨reduced.values,made.work+reduced.work+4⟩

def budget (context : Context) (leftBits rightBits precision : Nat) : Nat :=
  rawBudget leftBits rightBits precision+
    arrayBudget context precision (width leftBits rightBits precision)+4

theorem values_erasure (context : Context) (left right : List Int) (precision : Nat) :
    (multiply context left right precision).values=
      (List.ofFn (fun n : Fin precision => coefficient left right n)).map (normalize context) := by
  exact SEASeriesReductionWork.array_erasure context _

theorem result_length (context : Context) (left right : List Int) (precision : Nat) :
    (multiply context left right precision).values.length=precision := by
  rw [values_erasure,List.length_map,List.length_ofFn]

theorem result_bounds (context : Context) (left right : List Int) (leftBits rightBits precision : Nat)
    (hl : Bounded left leftBits) (hr : Bounded right rightBits) :
    Bounded (multiply context left right precision).values (outputBits context (width leftBits rightBits precision)) :=
  SEASeriesReductionWork.array_bits context _ _ (raw_bounds left right leftBits rightBits precision hl hr)

theorem complete_cost (context : Context) (left right : List Int) (leftBits rightBits precision : Nat)
    (hl : Bounded left leftBits) (hr : Bounded right rightBits) :
    (multiply context left right precision).work≤budget context leftBits rightBits precision := by
  have made := raw_cost left right leftBits rightBits precision hl hr
  have reduced := SEASeriesReductionWork.array_cost context _ _ (raw_bounds left right leftBits rightBits precision hl hr)
  rw [raw_length] at reduced
  exact Nat.add_le_add_right (Nat.add_le_add made reduced) 4

theorem result_coefficient (context : Context) (left right : List Int) (precision n : Nat) (inside : n<precision) :
    (multiply context left right precision).values.getD n 0=normalize context (coefficient left right n) := by
  rw [values_erasure,List.map_ofFn]
  rw [List.getD_eq_getElem _ _ (by rw [List.length_ofFn]; exact inside)]
  exact List.getElem_ofFn _

theorem integer_result (context : Context) (left right : List Int) (precision n : Nat)
    (integer : context.modulus=none) (inside : n<precision) :
    (multiply context left right precision).values.getD n 0=
      SEAEtaBinaryPower.finiteMultiply (fun i => left.getD i 0) (fun i => right.getD i 0) precision n := by
  rw [result_coefficient context left right precision n inside,integer_exact context _ integer,coefficient_exact]
  simp only [SEAEtaBinaryPower.finiteMultiply,SEAEtaPhase.finitePrefix,inside,↓reduceIte]

theorem modular_result (context : Context) (left right : List Int) (precision n p : Nat)
    (modular : context.modulus=some p) (inside : n<precision) :
    ((multiply context left right precision).values.getD n 0 : ZMod p)=
      SEAEtaBinaryPower.finiteMultiply (fun i => (left.getD i 0 : ZMod p))
        (fun i => (right.getD i 0 : ZMod p)) precision n := by
  rw [result_coefficient context left right precision n inside,modular_exact context _ p modular,SchoofIntBridge.cast_mod,coefficient_exact]
  simp only [SEAEtaBinaryPower.finiteMultiply,SEAEtaPhase.finitePrefix,inside,↓reduceIte,
    SEAEtaPhase.convolutionCoefficient,Int.cast_sum,Int.cast_mul]

end Cryptopals.SEASeriesMultiplyWork
