import SchoofCrtStepWork

set_option autoImplicit false

/-! The counter's supplied-candidate while boundary. Characteristic skips,
prefix cursor reads, the final failed while test and the normal route's
extra NextPrime input after its last selected prime are retained. Search
bodies remain explicit external work, to be bounded in the parameter
gate. Modulus products are charged by CRT, not a second time here.
Source equivalence for preselected mode uses characteristic-free input. -/
namespace Cryptopals.SchoofCounterSelectionWork

open EuclideanWorkBound SchoofCrtStepWork

def testCost (modulus bound : Nat) : Nat := divisionCharge 2 bound+divisionCharge modulus (2*bound)+5
def testBudget (modulusBits boundBits : Nat) : Nat := (boundBits+3)^2+(modulusBits+boundBits+3)^2+5

theorem test_cost (modulus bound modulusBits boundBits : Nat)
    (hm : modulus.size≤modulusBits) (hb : bound.size≤boundBits) :
    testCost modulus bound≤testBudget modulusBits boundBits := by
  have doubled := product_bits 2 bound 2 boundBits (by decide) hb
  have first := SchoofCrtInverseWork.mixed_division_charge 2 bound 2 boundBits (by decide) hb
  have second := SchoofCrtInverseWork.mixed_division_charge modulus (2*bound) modulusBits (boundBits+2) hm (by omega)
  unfold testCost testBudget
  nlinarith

def candidateCost (field value : Nat) (preselected : Bool) (count available : Nat) : Nat :=
  divisionCharge value field+4+
    if preselected then divisionCharge count available+available+7 else 0

def candidateBudget (fieldBits valueBits : Nat) (preselected : Bool) (count available : Nat) : Nat :=
  (valueBits+fieldBits+1)^2+4+
    if preselected then (count.size+available.size+1)^2+available+7 else 0

theorem candidate_cost (field value : Nat) (preselected : Bool) (count available : Nat) :
    candidateCost field value preselected count available≤candidateBudget field.size value.size preselected count available := by
  unfold candidateCost candidateBudget divisionCharge
  exact Nat.le_refl _

def incrementCost (count : Nat) : Nat := divisionCharge count 1+3
def incrementBudget (count : Nat) : Nat := (count.size+2)^2+3

theorem increment_cost (count : Nat) : incrementCost count=incrementBudget count := by rfl

structure Report where
  chosen : List Nat
  visited : List Nat
  remaining : List Nat
  modulus : Nat
  count : Nat
  tests : Nat
  done : Bool
  work : Nat
  searches : List Nat

def select (field bound : Nat) (preselected : Bool) : List Nat → Nat → Nat → Report
  | inputs,modulus,count =>
      let checked := testCost modulus bound
      if 2*bound<modulus then ⟨[],[],inputs,modulus,count,1,true,checked,[]⟩ else
        match inputs with
        | [] => ⟨[],[],[],modulus,count,1,false,checked+1,[]⟩
        | value::rest =>
            let paid := checked+candidateCost field value preselected count (count+(value::rest).length)
            if value=field then
              let later := select field bound preselected rest modulus count
              ⟨later.chosen,value::later.visited,later.remaining,later.modulus,later.count,later.tests+1,
                later.done,paid+later.work+4,value::later.searches⟩
            else
              let later := select field bound preselected rest (modulus*value) (count+1)
              ⟨value::later.chosen,value::later.visited,later.remaining,later.modulus,later.count,later.tests+1,
                later.done,paid+incrementCost count+later.work+6,
                if preselected then later.searches else value::later.searches⟩
termination_by inputs _ _ => inputs.length

def budget (field bound : Nat) (preselected : Bool) : List Nat → Nat → Nat → Nat
  | [],modulusBits,_ => testBudget modulusBits bound.size+1
  | value::rest,modulusBits,count =>
      testBudget modulusBits bound.size+candidateBudget field.size value.size preselected count (count+(value::rest).length)+
        if value=field then budget field bound preselected rest modulusBits count+4
        else incrementBudget count+budget field bound preselected rest (modulusBits+value.size) (count+1)+6

theorem complete_cost (field bound : Nat) (preselected : Bool) (inputs : List Nat) (modulus count bits : Nat)
    (hm : modulus.size≤bits) : (select field bound preselected inputs modulus count).work≤budget field bound preselected inputs bits count := by
  induction inputs generalizing modulus count bits with
  | nil =>
      have paid := test_cost modulus bound bits bound.size hm (Nat.le_refl _)
      unfold select budget
      dsimp only
      split <;> dsimp only <;> omega
  | cons value rest ih =>
      have tested := test_cost modulus bound bits bound.size hm (Nat.le_refl _)
      have read := candidate_cost field value preselected count (count+(value::rest).length)
      have inc := increment_cost count
      have skipped := ih modulus count bits hm
      have product := product_bits modulus value bits value.size hm (Nat.le_refl _)
      have advanced := ih (modulus*value) (count+1) (bits+value.size) product
      unfold select budget
      dsimp only
      split
      · split <;> dsimp only <;> omega
      · split <;> dsimp only <;> omega

theorem visited_prefix (field bound : Nat) (preselected : Bool) (inputs : List Nat) (modulus count : Nat) :
    (select field bound preselected inputs modulus count).visited++
      (select field bound preselected inputs modulus count).remaining=inputs := by
  induction inputs generalizing modulus count with
  | nil => unfold select; split <;> rfl
  | cons value rest ih =>
      unfold select
      dsimp only
      split
      · rfl
      · split <;> simpa only [List.cons_append] using congrArg (value::·) (ih _ _)

theorem chosen_filter (field bound : Nat) (preselected : Bool) (inputs : List Nat) (modulus count : Nat) :
    (select field bound preselected inputs modulus count).chosen=
      (select field bound preselected inputs modulus count).visited.filter (fun value => value≠field) := by
  induction inputs generalizing modulus count with
  | nil => unfold select; split <;> rfl
  | cons value rest ih =>
      unfold select
      dsimp only
      split
      · rfl
      · split
        · rename_i same
          simpa only [List.filter_cons,same,ne_eq,not_true_eq_false,decide_false,Bool.false_eq_true,↓reduceIte] using ih modulus count
        · rename_i different
          simpa only [List.filter_cons,ne_eq,different,not_false_eq_true,decide_true,↓reduceIte] using
            congrArg (value::·) (ih (modulus*value) (count+1))

theorem chosen_not_field (field bound : Nat) (preselected : Bool) (inputs : List Nat) (modulus count value : Nat)
    (member : value∈(select field bound preselected inputs modulus count).chosen) : value≠field := by
  rw [chosen_filter] at member
  exact of_decide_eq_true (List.mem_filter.mp member).2

theorem chosen_member (field bound : Nat) (preselected : Bool) (inputs : List Nat) (modulus count value : Nat)
    (member : value∈(select field bound preselected inputs modulus count).chosen) : value∈inputs := by
  rw [chosen_filter] at member
  have visited := (List.mem_filter.mp member).1
  rw [← visited_prefix field bound preselected inputs modulus count]
  exact List.mem_append_left _ visited

theorem final_modulus (field bound : Nat) (preselected : Bool) (inputs : List Nat) (modulus count : Nat) :
    (select field bound preselected inputs modulus count).modulus=
      modulus*(select field bound preselected inputs modulus count).chosen.prod := by
  induction inputs generalizing modulus count with
  | nil => unfold select; split <;> simp only [List.prod_nil,Nat.mul_one]
  | cons value rest ih =>
      unfold select
      dsimp only
      split
      · simp only [List.prod_nil,Nat.mul_one]
      · split
        · exact ih modulus count
        · simpa only [List.prod_cons,Nat.mul_assoc] using ih (modulus*value) (count+1)

theorem final_count (field bound : Nat) (preselected : Bool) (inputs : List Nat) (modulus count : Nat) :
    (select field bound preselected inputs modulus count).count=
      count+(select field bound preselected inputs modulus count).chosen.length := by
  induction inputs generalizing modulus count with
  | nil => unfold select; split <;> simp only [List.length_nil,Nat.add_zero]
  | cons value rest ih =>
      unfold select
      dsimp only
      split
      · simp only [List.length_nil,Nat.add_zero]
      · split
        · exact ih modulus count
        · have later := ih (modulus*value) (count+1)
          change (select field bound preselected rest (modulus*value) (count+1)).count=
            count+(value::(select field bound preselected rest (modulus*value) (count+1)).chosen).length
          simp only [List.length_cons]
          omega

theorem test_count (field bound : Nat) (preselected : Bool) (inputs : List Nat) (modulus count : Nat) :
    (select field bound preselected inputs modulus count).tests=
      (select field bound preselected inputs modulus count).visited.length+1 := by
  induction inputs generalizing modulus count with
  | nil => unfold select; split <;> rfl
  | cons value rest ih =>
      unfold select
      dsimp only
      split
      · rfl
      · split <;> simp only [List.length_cons,ih]

theorem done_iff (field bound : Nat) (preselected : Bool) (inputs : List Nat) (modulus count : Nat) :
    (select field bound preselected inputs modulus count).done=true ↔
      2*bound<(select field bound preselected inputs modulus count).modulus := by
  induction inputs generalizing modulus count with
  | nil => unfold select; split <;> simp_all only [Bool.false_eq_true]
  | cons value rest ih =>
      unfold select
      dsimp only
      split
      · rename_i wide; exact iff_of_true rfl wide
      · split <;> exact ih _ _

theorem sufficient (field bound : Nat) (preselected : Bool) (inputs : List Nat) (modulus count : Nat)
    (wide : 2*bound<modulus*(inputs.filter (fun value => value≠field)).prod) :
    (select field bound preselected inputs modulus count).done=true := by
  induction inputs generalizing modulus count with
  | nil =>
      have stopped : 2*bound<modulus := by simpa only [List.filter_nil,List.prod_nil,Nat.mul_one] using wide
      simp only [select,ite_eq_left stopped]
  | cons value rest ih =>
      unfold select
      dsimp only
      split
      · rfl
      · split
        · rename_i same
          apply ih modulus count
          simpa only [List.filter_cons,same,ne_eq,not_true_eq_false,decide_false,Bool.false_eq_true,↓reduceIte] using wide
        · rename_i different
          apply ih (modulus*value) (count+1)
          simpa only [List.filter_cons,ne_eq,different,not_false_eq_true,decide_true,↓reduceIte,List.prod_cons,Nat.mul_assoc] using wide

theorem normal_searches (field bound : Nat) (inputs : List Nat) (modulus count : Nat) :
    (select field bound false inputs modulus count).searches=(select field bound false inputs modulus count).visited := by
  induction inputs generalizing modulus count with
  | nil => unfold select; split <;> rfl
  | cons value rest ih =>
      unfold select
      dsimp only
      split
      · rfl
      · split <;> simp only [Bool.false_eq_true,↓reduceIte,ih]

theorem preselected_searches (field bound : Nat) (inputs : List Nat) (modulus count : Nat) :
    (select field bound true inputs modulus count).searches=
      (select field bound true inputs modulus count).visited.filter (fun value => value=field) := by
  induction inputs generalizing modulus count with
  | nil => unfold select; split <;> rfl
  | cons value rest ih =>
      unfold select
      dsimp only
      split
      · rfl
      · split
        · rename_i same
          simpa only [List.filter_cons,same,decide_true,↓reduceIte] using congrArg (value::·) (ih modulus count)
        · rename_i different
          simpa only [List.filter_cons,different,decide_false,Bool.false_eq_true,↓reduceIte] using ih (modulus*value) (count+1)

theorem characteristic_free_chosen (field bound : Nat) (preselected : Bool) (inputs : List Nat)
    (modulus count : Nat) (notField : field∉inputs) :
    (select field bound preselected inputs modulus count).chosen=
      (select field bound preselected inputs modulus count).visited := by
  induction inputs generalizing modulus count with
  | nil => unfold select; split <;> rfl
  | cons value rest ih =>
      have different : value≠field := by
        intro same
        apply notField
        rw [← same]
        exact List.mem_cons_self
      have tail : field∉rest := fun member => notField (List.mem_cons_of_mem value member)
      unfold select
      dsimp only
      split
      · rfl
      · exact congrArg (value::·) (ih _ _ tail)

/-- With a valid preselected stream, cursor plus unconsumed length is
the original prefix-array length. The read allowance therefore uses the
actual fixed capacity, even on its last reached entry. -/
theorem cursor_capacity (field bound : Nat) (preselected : Bool) (inputs : List Nat)
    (modulus count : Nat) (notField : field∉inputs) :
    (select field bound preselected inputs modulus count).count+
      (select field bound preselected inputs modulus count).remaining.length=count+inputs.length := by
  have joined := congrArg List.length (visited_prefix field bound preselected inputs modulus count)
  have counted := final_count field bound preselected inputs modulus count
  rw [characteristic_free_chosen field bound preselected inputs modulus count notField] at counted
  simp only [List.length_append] at joined
  omega

end Cryptopals.SchoofCounterSelectionWork
