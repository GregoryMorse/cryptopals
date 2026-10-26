import SchoofDivisionFreeMemo
import SchoofOddDegree
import SchoofSignedProductWork

set_option autoImplicit false

/-! Unconditional upper degree and canonical coefficient bounds for every
memoized index, including indices divisible by the field characteristic.
No coprimality or nonvanishing hypothesis is used for these upper bounds. -/
namespace Cryptopals.SchoofDivisionMemoBounds

open SchoofTorsionRing SchoofIntBridge SchoofSignedProductWork

theorem canonical_length_bound (p : Nat) [Fact (Nat.Prime p)] (values : List Int)
    (canonical : normalizeFieldArray p values=values) (degree : Nat)
    (bounded : (fromCoefficients (castCoefficients p values)).natDegree ≤ degree) :
    values.length ≤ degree+1 := by
  by_cases empty : values=[]
  · simp only [empty,List.length_nil]
    omega
  · have nonempty : normalizeFieldArray p values ≠ [] := by rwa [canonical]
    have exactDegree := normalizeFieldArray_natDegree p values nonempty
    rw [canonical] at exactDegree
    have positive := List.length_pos_of_ne_nil empty
    omega

theorem canonical_height_bound (p height : Nat) (positive : 0 < p) (within : p < 2^height)
    (values : List Int) (canonical : normalizeFieldArray p values=values) :
    ∀ value ∈ values, value.natAbs.size ≤ height := by
  intro value member
  have reduced := normalizeFieldArray_mem_reduced p values value (by rwa [canonical])
  have cell : SchoofCanonicalCoefficients.Cell p value := by
    rw [← reduced]
    exact SchoofCanonicalCoefficients.modulo_cell p positive value
  exact Nat.size_le.mpr
    ((SchoofCanonicalCoefficients.cell_nat_abs p value cell).trans within)

theorem classical_pre_degree (p : Nat) (a b : Int) (n : Nat) :
    ((shortCurve (a : ZMod p) (b : ZMod p)).preΨ (n : Int)).natDegree ≤ n^2 := by
  have degree := (shortCurve (a : ZMod p) (b : ZMod p)).natDegree_preΨ_le (n : Int)
  simp only [Int.natAbs_natCast] at degree
  have division := Nat.div_le_self (n^2-if Even (n : Int) then 4 else 1) 2
  have subtraction := Nat.sub_le (n^2) (if Even (n : Int) then 4 else 1)
  omega

theorem classical_tagged_degree (p : Nat) (a b : Int) (n : Nat) :
    (classicalTagged (a : ZMod p) (b : ZMod p) (n : Int)).coefficient.natDegree ≤ n^2 := by
  unfold classicalTagged
  split
  · change (2*(shortCurve (a : ZMod p) (b : ZMod p)).preΨ (n : Int)).natDegree ≤ n^2
    have product := Polynomial.natDegree_mul_le (p := (2 : Polynomial (ZMod p)))
      (q := (shortCurve (a : ZMod p) (b : ZMod p)).preΨ (n : Int))
    simp only [Polynomial.natDegree_ofNat,Nat.zero_add] at product
    exact product.trans (classical_pre_degree p a b n)
  · exact classical_pre_degree p a b n

theorem tagged_spec_degree (p : Nat) [Fact (Nat.Prime p)] (a b half : Int)
    (halfLaw : (2 : ZMod p)*(half : ZMod p)=1) (n : Nat) :
    (fromCoefficients (castCoefficients p
      (SchoofDivisionMemo.spec p a b half halfLaw n).coefficient)).natDegree ≤ n^2 := by
  by_cases zero : n=0
  · subst n
    have returned := SchoofDivisionMemo.spec_returned p a b half halfLaw 0 1 (by decide)
    change some ⟨[],false⟩ = some (SchoofDivisionMemo.spec p a b half halfLaw 0) at returned
    rw [← Option.some.inj returned]
    simp [castCoefficients,fromCoefficients_empty]
  · obtain ⟨answer,returned,meaning⟩ := SchoofDivisionSource.psiFuel_correct
      p a b half halfLaw n (n+1) (by omega) (by omega)
    rw [SchoofDivisionMemo.spec_returned p a b half halfLaw n (n+1) (by omega)] at returned
    cases Option.some.inj returned
    have coefficients := congrArg Tagged.coefficient meaning
    change fromCoefficients (castCoefficients p
      (SchoofDivisionMemo.spec p a b half halfLaw n).coefficient) =
      (classicalTagged (a : ZMod p) (b : ZMod p) (n : Int)).coefficient at coefficients
    rw [coefficients]
    exact classical_tagged_degree p a b n

theorem tagged_spec_bounded (p height : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (within : p < 2^height) (a b half : Int)
    (halfLaw : (2 : ZMod p)*(half : ZMod p)=1) (n : Nat) :
    Bounded height (n^2+1) (SchoofDivisionMemo.spec p a b half halfLaw n).coefficient := by
  have canonical := SchoofDivisionCanonical.psiFuel_canonical p large a b half (n+1) n
    (SchoofDivisionMemo.spec p a b half halfLaw n)
    (SchoofDivisionMemo.spec_returned p a b half halfLaw n (n+1) (by omega))
  exact ⟨canonical_length_bound p _ canonical (n^2) (tagged_spec_degree p a b half halfLaw n),
    canonical_height_bound p height (by omega) within _ canonical⟩

private theorem multiply_canonical (p : Nat) (left right : List Int) :
    normalizeFieldArray p (multiplyIntegerLoopsSkip p left right) =
      multiplyIntegerLoopsSkip p left right := by
  rw [multiplyIntegerLoopsSkip_eq]
  exact normalizeFieldArray_multiplyIntegerLoops p left right

theorem free_base_canonical (p : Nat) (large : 3 < p) (a b : Int) (n : Nat) (small : n ≤ 4) :
    normalizeFieldArray p (SchoofDivisionFree.base p a b n) = SchoofDivisionFree.base p a b n := by
  have one : (1 : Int)%(p : Int)=1 :=
    Int.emod_eq_of_lt (by omega) (by exact_mod_cast (show 1 < p by omega))
  interval_cases n
  · rfl
  · simp [SchoofDivisionFree.base,normalizeFieldArray,reduceIntegerCoefficients,trimIntegerHighZeros,one]
  · simp [SchoofDivisionFree.base,normalizeFieldArray,reduceIntegerCoefficients,trimIntegerHighZeros,one]
  · exact normalizeFieldArray_idempotent p _
  · exact multiply_canonical p _ _

private def All {A : Type} (post : A → Prop) (result : Option A) : Prop :=
  ∀ value, result=some value → post value

private theorem all_bind {A B : Type} (first : Option A) (next : A → Option B)
    (post : B → Prop) (law : ∀ value, All post (next value)) :
    All post (first.bind next) := by
  cases first with
  | none => intro value impossible; cases impossible
  | some value => exact law value

theorem free_returned_canonical (p : Nat) (large : 3 < p) (a b : Int)
    (fuel n : Nat) (answer : List Int)
    (returned : SchoofDivisionFree.prePsiFuel p a b fuel n = some answer) :
    normalizeFieldArray p answer=answer := by
  have all : All (fun value => normalizeFieldArray p value=value)
      (SchoofDivisionFree.prePsiFuel p a b fuel n) := by
    cases fuel with
    | zero => intro value impossible; cases impossible
    | succ fuel =>
        rw [SchoofDivisionFree.prePsiFuel]
        split
        · intro value observed
          cases Option.some.inj observed
          exact free_base_canonical p large a b n (by assumption)
        · split
          · apply all_bind; intro upper
            apply all_bind; intro middle
            apply all_bind; intro lower
            apply all_bind; intro high value observed
            cases Option.some.inj observed
            unfold SchoofDivisionFree.oddStep
            split <;> exact normalizeFieldArray_idempotent p _
          · apply all_bind; intro upper
            apply all_bind; intro middle
            apply all_bind; intro left
            apply all_bind; intro lower
            apply all_bind; intro right value observed
            cases Option.some.inj observed
            exact multiply_canonical p _ _
  exact all answer returned

theorem free_spec_degree (p : Nat) (a b : Int) (n : Nat) :
    (fromCoefficients (castCoefficients p (SchoofDivisionFreeMemo.spec p a b n))).natDegree ≤ n^2 := by
  by_cases zero : n=0
  · subst n
    rw [SchoofDivisionFreeMemo.spec_base p a b 0 (by decide)]
    simp [SchoofDivisionFree.base,castCoefficients,fromCoefficients_empty]
  · rw [SchoofDivisionFreeMemo.spec_meaning p a b n (by omega)]
    exact classical_pre_degree p a b n

theorem free_spec_bounded (p height : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (within : p < 2^height) (a b : Int) (n : Nat) :
    Bounded height (n^2+1) (SchoofDivisionFreeMemo.spec p a b n) := by
  have canonical := free_returned_canonical p large a b (n+1) n
    (SchoofDivisionFreeMemo.spec p a b n)
    (SchoofDivisionFreeMemo.spec_returned p a b n (n+1) (by omega))
  exact ⟨canonical_length_bound p _ canonical (n^2) (free_spec_degree p a b n),
    canonical_height_bound p height (by omega) within _ canonical⟩

theorem tagged_selected_index_bound (p height : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (within : p < 2^height) (a b half : Int)
    (halfLaw : (2 : ZMod p)*(half : ZMod p)=1) (root index : Nat) (selected : index ≤ root) :
    Bounded height (root^2+1) (SchoofDivisionMemo.spec p a b half halfLaw index).coefficient := by
  have actual := tagged_spec_bounded p height large within a b half halfLaw index
  have square := Nat.pow_le_pow_left selected 2
  have length := actual.1
  exact ⟨by omega,actual.2⟩

theorem free_selected_index_bound (p height : Nat) [Fact (Nat.Prime p)] (large : 3 < p)
    (within : p < 2^height) (a b : Int) (root index : Nat) (selected : index ≤ root) :
    Bounded height (root^2+1) (SchoofDivisionFreeMemo.spec p a b index) := by
  have actual := free_spec_bounded p height large within a b index
  have square := Nat.pow_le_pow_left selected 2
  have length := actual.1
  exact ⟨by omega,actual.2⟩

end Cryptopals.SchoofDivisionMemoBounds
