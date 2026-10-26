import SchoofReductionSweepWork

set_option autoImplicit false

/-! Literal nonmonic polynomial division, with its fixed quotient array,
dynamically trimmed remainder, and the actual reached arithmetic charges.
The inverse law is the same algebraic input as the existing source model;
the wrapper's manual field inverse has a separate proved work budget. -/
namespace Cryptopals.SchoofDivisionLoopWork

open SchoofIntBridge SchoofCanonicalCoefficients

structure Report where
  quotient : List Int
  values : List Int
  rows : Nat
  updates : Nat
  pops : Nat
  checks : Nat
  cost : Nat
  offsets : List Nat

noncomputable def run (p : Nat) [Fact (Nat.Prime p)]
    (initial : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1) :
    (values quotient : List Int) →
      (space : values.length - initial.length ≤ quotient.length) →
      (unused : ∀ index (within : index < quotient.length),
        index < values.length - initial.length →
          quotient.get ⟨index, within⟩ = 0) →
      Report
  | values, quotient, space, unused =>
      if enough : initial.length + 1 ≤ values.length then
        let offset := values.length - (initial.length + 1)
        let atEnd : offset + (initial ++ [lead]).length = values.length := by
          simp [offset]
          omega
        let top := offset + initial.length
        let topRange : top < values.length := by
          simp only [List.length_append, List.length_singleton] at atEnd
          dsimp [top]
          omega
        let factor := (values.get ⟨top, topRange⟩ * inverseLead) % (p : Int)
        let updated := subtractIntegerRow p values (initial ++ [lead]) offset
          factor (by omega)
        let reduced := trimIntegerHighZeros updated
        let shorter : reduced.length < values.length :=
          subtractIntegerRow_trim_strictly_shorter p values initial offset lead
            inverseLead atEnd inverseLaw
        let quotientRange : offset < quotient.length := by
          dsimp [offset]
          omega
        let nextQuotient := quotient.set offset factor
        let nextSpace : reduced.length - initial.length ≤ nextQuotient.length := by
          simp [nextQuotient]
          omega
        let nextUnused : ∀ index (within : index < nextQuotient.length),
            index < reduced.length - initial.length →
              nextQuotient.get ⟨index, within⟩ = 0 := by
          intro index within below
          have oldRange : index < quotient.length := by
            simpa [nextQuotient] using within
          have oldZero := unused index oldRange (by omega)
          have different : offset ≠ index := by dsimp [offset]; omega
          simpa only [List.get_eq_getElem] using
            (show nextQuotient[index] = 0 by
              rw [List.getElem_set_of_ne different]
              exact oldZero)
        let later := run p initial lead inverseLead inverseLaw reduced
          nextQuotient nextSpace nextUnused
        let trimmed := SchoofTrimWork.run updated
        ⟨later.quotient,later.values,later.rows+1,
          later.updates+(initial ++ [lead]).length,later.pops+trimmed.pops,
          later.checks+trimmed.checks,
          later.cost+SchoofSubtractionRowWork.factorCost p (values.get ⟨top,topRange⟩) inverseLead+
            SchoofSubtractionRowWork.rowCost p values (initial ++ [lead]) offset factor atEnd.le+
            trimmed.checks+6,offset::later.offsets⟩
      else ⟨quotient,values,0,0,0,0,1,[]⟩
termination_by values quotient _ _ => values.length
decreasing_by
  exact shorter

variable (p : Nat) [Fact (Nat.Prime p)] (initial : List Int) (lead inverseLead : Int)
    (inverseLaw : (lead : ZMod p) * (inverseLead : ZMod p) = 1)

theorem result_exact (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length-initial.length → quotient.get ⟨index,within⟩ = 0) :
    let report := run p initial lead inverseLead inverseLaw values quotient space unused
    (report.quotient,report.values) =
      integerDynamicDivision p initial lead inverseLead inverseLaw values quotient space unused := by
  fun_induction run p initial lead inverseLead inverseLaw values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd top topRange factor
      updated reduced shorter quotientRange nextQuotient nextSpace nextUnused later trimmed _ _ ih =>
      rw [integerDynamicDivision]
      simp only [enough,↓reduceDIte]
      exact ih
  | case2 sourceValues sourceQuotient sourceSpace sourceUnused enough =>
      rw [integerDynamicDivision]
      simp only [enough,↓reduceDIte]

theorem rows_bound (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length-initial.length → quotient.get ⟨index,within⟩ = 0) :
    (run p initial lead inverseLead inverseLaw values quotient space unused).rows ≤ values.length-initial.length := by
  fun_induction run p initial lead inverseLead inverseLaw values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd top topRange factor
      updated reduced shorter quotientRange nextQuotient nextSpace nextUnused later trimmed _ _ ih =>
      dsimp only [later] at *
      omega
  | case2 => exact Nat.zero_le _

theorem updates_exact (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length-initial.length → quotient.get ⟨index,within⟩ = 0) :
    let report := run p initial lead inverseLead inverseLaw values quotient space unused
    report.updates = report.rows*(initial.length+1) := by
  fun_induction run p initial lead inverseLead inverseLaw values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd top topRange factor
      updated reduced shorter quotientRange nextQuotient nextSpace nextUnused later trimmed _ _ ih =>
      dsimp only [later] at *
      simp only [List.length_append,List.length_singleton,Nat.add_mul,Nat.one_mul]
      exact congrArg (· + (initial.length+1)) ih
  | case2 => simp only [Nat.zero_mul]

theorem pops_telescope (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length-initial.length → quotient.get ⟨index,within⟩ = 0) :
    let report := run p initial lead inverseLead inverseLaw values quotient space unused
    report.pops+report.values.length = values.length := by
  fun_induction run p initial lead inverseLead inverseLaw values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd top topRange factor
      updated reduced shorter quotientRange nextQuotient nextSpace nextUnused later trimmed _ _ ih =>
      have trimCount := SchoofTrimWork.pops_exact updated
      rw [SchoofTrimWork.result_exact] at trimCount
      have rowLength := subtractIntegerRow_length p sourceValues (initial ++ [lead]) offset factor atEnd.le
      dsimp only [later,trimmed,reduced,updated] at *
      omega
  | case2 => simp only [Nat.zero_add]

theorem checks_exact (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length-initial.length → quotient.get ⟨index,within⟩ = 0) :
    let report := run p initial lead inverseLead inverseLaw values quotient space unused
    report.checks = report.pops+report.rows := by
  fun_induction run p initial lead inverseLead inverseLaw values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd top topRange factor
      updated reduced shorter quotientRange nextQuotient nextSpace nextUnused later trimmed _ _ ih =>
      have trimCount := SchoofTrimWork.checks_exact updated
      dsimp only [later,trimmed] at *
      omega
  | case2 => rfl

theorem offsets_count (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length-initial.length → quotient.get ⟨index,within⟩ = 0) :
    let report := run p initial lead inverseLead inverseLaw values quotient space unused
    report.offsets.length = report.rows := by
  fun_induction run p initial lead inverseLead inverseLaw values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd top topRange factor
      updated reduced shorter quotientRange nextQuotient nextSpace nextUnused later trimmed _ _ ih =>
      dsimp only [later] at *
      simpa only [List.length_cons] using congrArg (·+1) ih
  | case2 => rfl

theorem offsets_bound (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length-initial.length → quotient.get ⟨index,within⟩ = 0) :
    ∀ index ∈ (run p initial lead inverseLead inverseLaw values quotient space unused).offsets,
      index < values.length-initial.length := by
  fun_induction run p initial lead inverseLead inverseLaw values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd top topRange factor
      updated reduced shorter quotientRange nextQuotient nextSpace nextUnused later trimmed _ _ ih =>
      intro index member
      rcases List.mem_cons.mp member with first | rest
      · dsimp only [offset] at first; omega
      · have bound := ih index rest
        omega
  | case2 => intro index member; cases member

theorem offsets_decreasing (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length-initial.length → quotient.get ⟨index,within⟩ = 0) :
    (run p initial lead inverseLead inverseLaw values quotient space unused).offsets.Pairwise (· > ·) := by
  fun_induction run p initial lead inverseLead inverseLaw values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd top topRange factor
      updated reduced shorter quotientRange nextQuotient nextSpace nextUnused later trimmed _ _ ih =>
      apply List.pairwise_cons.mpr
      refine ⟨?_,ih⟩
      intro index member
      have bound := offsets_bound p initial lead inverseLead inverseLaw reduced nextQuotient nextSpace nextUnused index member
      dsimp only [offset]
      omega
  | case2 => exact List.Pairwise.nil

theorem remainder_canonical (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length-initial.length → quotient.get ⟨index,within⟩ = 0)
    (valid : Canonical p values) :
    Canonical p (run p initial lead inverseLead inverseLaw values quotient space unused).values := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  fun_induction run p initial lead inverseLead inverseLaw values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd top topRange factor
      updated reduced shorter quotientRange nextQuotient nextSpace nextUnused later trimmed _ _ ih =>
      exact ih (trim_canonical p updated (row_canonical p positive sourceValues (initial ++ [lead]) offset factor atEnd.le valid))
  | case2 => exact valid

omit [Fact (Nat.Prime p)] in
theorem set_canonical (values : List Int) (index : Nat) (value : Int)
    (valid : Canonical p values) (valueValid : Cell p value) : Canonical p (values.set index value) := by
  intro next member
  obtain ⟨position,within,same⟩ := List.mem_iff_getElem.mp member
  have oldWithin : position < values.length := by simpa only [List.length_set] using within
  by_cases equal : index = position
  · subst position
    simp only [List.getElem_set_self] at same
    exact same ▸ valueValid
  · rw [List.getElem_set_of_ne equal] at same
    exact same ▸ valid _ (List.getElem_mem oldWithin)

theorem quotient_length (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length-initial.length → quotient.get ⟨index,within⟩ = 0) :
    (run p initial lead inverseLead inverseLaw values quotient space unused).quotient.length = quotient.length := by
  fun_induction run p initial lead inverseLead inverseLaw values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd top topRange factor
      updated reduced shorter quotientRange nextQuotient nextSpace nextUnused later trimmed _ _ ih =>
      exact ih.trans (List.length_set ..)
  | case2 => rfl

theorem quotient_canonical (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length-initial.length → quotient.get ⟨index,within⟩ = 0)
    (valid : Canonical p quotient) :
    Canonical p (run p initial lead inverseLead inverseLaw values quotient space unused).quotient := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  fun_induction run p initial lead inverseLead inverseLaw values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd top topRange factor
      updated reduced shorter quotientRange nextQuotient nextSpace nextUnused later trimmed _ _ ih =>
      exact ih (set_canonical p sourceQuotient offset factor valid (modulo_cell p positive _))
  | case2 => exact valid

def perRowBudget (bits degree : Nat) : Nat :=
  SchoofSubtractionRowWork.factorBudget bits + (degree+1)*SchoofSubtractionRowWork.updateBudget bits + 8

theorem reached_cost_bound (bits : Nat) (within : p<2^bits) (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length-initial.length → quotient.get ⟨index,within⟩ = 0)
    (valid : Canonical p values) (divisorValid : Canonical p (initial ++ [lead]))
    (inverseValid : Cell p inverseLead) :
    let report := run p initial lead inverseLead inverseLaw values quotient space unused
    report.cost ≤ report.rows*perRowBudget bits initial.length+report.pops+1 := by
  have positive : 0<p := (Fact.out : Nat.Prime p).pos
  fun_induction run p initial lead inverseLead inverseLaw values quotient space unused with
  | case1 sourceValues sourceQuotient sourceSpace sourceUnused enough offset atEnd top topRange factor
      updated reduced shorter quotientRange nextQuotient nextSpace nextUnused later trimmed _ _ ih =>
      have factorValid : Cell p factor := modulo_cell p positive _
      have rowValid := row_canonical p positive sourceValues (initial ++ [lead]) offset factor atEnd.le valid
      have nextValid := trim_canonical p updated rowValid
      have laterBound := ih nextValid
      have factorBound := SchoofSubtractionRowWork.factor_cost_bound p bits positive within
        (sourceValues.get ⟨top,topRange⟩) inverseLead (get_cell p sourceValues top topRange valid) inverseValid
      have rowBound := SchoofSubtractionRowWork.row_cost_bound p bits positive within
        sourceValues (initial ++ [lead]) offset factor atEnd.le valid divisorValid factorValid
      have trimCount := SchoofTrimWork.checks_exact updated
      dsimp only [later,trimmed] at *
      simp only [List.length_append,List.length_singleton] at rowBound
      rw [Nat.add_mul,Nat.one_mul]
      unfold perRowBudget at *
      omega
  | case2 => simp only [Nat.zero_mul,Nat.zero_add,le_refl]

theorem cost_bound (bits : Nat) (within : p<2^bits) (values quotient : List Int)
    (space : values.length-initial.length ≤ quotient.length)
    (unused : ∀ index (within : index < quotient.length),
      index < values.length-initial.length → quotient.get ⟨index,within⟩ = 0)
    (valid : Canonical p values) (divisorValid : Canonical p (initial ++ [lead]))
    (inverseValid : Cell p inverseLead) :
    (run p initial lead inverseLead inverseLaw values quotient space unused).cost ≤
      (values.length-initial.length)*perRowBudget bits initial.length+values.length+1 := by
  have reached := reached_cost_bound p initial lead inverseLead inverseLaw bits within values quotient space unused valid divisorValid inverseValid
  have rows := rows_bound p initial lead inverseLead inverseLaw values quotient space unused
  have pops := pops_telescope p initial lead inverseLead inverseLaw values quotient space unused
  have multiplied := Nat.mul_le_mul_right (perRowBudget bits initial.length) rows
  omega

end Cryptopals.SchoofDivisionLoopWork
