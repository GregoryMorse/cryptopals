import SchoofPolynomialArithmeticWork

set_option autoImplicit false

/-! Exact early-stopping Newton widths, logarithmic rounds per request,
and telescoping update counts across arbitrary cache requests. Clamping
the final step means many tiny requests need not have logarithmically
many updates in total. -/
namespace Cryptopals.SchoofNewtonPrecisionWork

structure Report where
  final : Nat
  widths : List Nat

def grow (target current : Nat) (positive : 0<current) : Report :=
  if more : current < target then
    let next := min (2*current) target
    let later := grow target next (by dsimp only [next]; omega)
    ⟨later.final,next::later.widths⟩
  else ⟨current,[]⟩
termination_by target-current
decreasing_by omega

theorem final_exact (target current : Nat) (positive : 0<current) :
    (grow target current positive).final = max current target := by
  fun_induction grow target current positive with
  | case1 current positive more next later ih =>
      dsimp only [later,next] at *
      omega
  | case2 => dsimp only; omega

theorem hit_exact (target current : Nat) (positive : 0<current) (hit : target ≤ current) :
    grow target current positive = ⟨current,[]⟩ := by
  rw [grow]
  simp only [show ¬ current<target by omega,↓reduceDIte]

theorem widths_positive (target current : Nat) (positive : 0<current) :
    ∀ width ∈ (grow target current positive).widths, 0<width ∧ width ≤ target := by
  fun_induction grow target current positive with
  | case1 current positive more next later ih =>
      intro width member
      rcases List.mem_cons.mp member with first | rest
      · dsimp only [next] at first; constructor <;> omega
      · exact ih width rest
  | case2 => intro width member; cases member

theorem rounds_by_difference (target current : Nat) (positive : 0<current) :
    (grow target current positive).widths.length ≤ (grow target current positive).final-current := by
  fun_induction grow target current positive with
  | case1 current positive more next later ih =>
      have laterFinal := final_exact target next (by dsimp only [next]; omega)
      dsimp only [later,next] at *
      simp only [List.length_cons]
      omega
  | case2 => simp only [List.length_nil,Nat.sub_self,le_refl]

theorem rounds_by_fuel (fuel target current : Nat) (positive : 0<current)
    (reaches : target ≤ current*2^fuel) : (grow target current positive).widths.length ≤ fuel := by
  induction fuel generalizing current with
  | zero =>
      have hit : target ≤ current := by simpa only [pow_zero,Nat.mul_one] using reaches
      rw [hit_exact target current positive hit]
      exact le_refl _
  | succ fuel ih =>
      rw [grow]
      split
      · rename_i more
        let next := min (2*current) target
        have nextPositive : 0<next := by dsimp only [next]; omega
        have nextReaches : target ≤ next*2^fuel := by
          by_cases cap : target ≤ 2*current
          · have same : next=target := Nat.min_eq_right cap
            rw [same]
            exact Nat.le_mul_of_pos_right _ (by positivity)
          · have same : next=2*current := Nat.min_eq_left (by omega)
            rw [same]
            simpa only [pow_succ,Nat.mul_assoc,Nat.mul_left_comm,Nat.mul_comm] using reaches
        exact Nat.add_le_add_right (ih next nextPositive nextReaches) 1
      · simp only [List.length_nil,Nat.zero_le]

theorem rounds_logarithmic (target current : Nat) (positive : 0<current) :
    (grow target current positive).widths.length ≤ target.size := by
  apply rounds_by_fuel target.size target current positive
  have lower := Nat.mul_le_mul_right (2^target.size) (show 1≤current by omega)
  have upper := (Nat.lt_size_self target).le
  simp only [Nat.one_mul] at lower
  omega

theorem widths_sum_bound (target current : Nat) (positive : 0<current) :
    (grow target current positive).widths.sum ≤ target*(grow target current positive).widths.length := by
  have bounded := SchoofSubtractionRowWork.sum_map_bound (grow target current positive).widths id target
    (fun width member => (widths_positive target current positive width member).2)
  simpa only [List.map_id,Nat.mul_comm] using bounded

def many (requests : List Nat) (current : Nat) (positive : 0<current) : Report :=
  match requests with
  | [] => ⟨current,[]⟩
  | target::rest =>
      let first := grow target current positive
      let later := many rest first.final (by rw [final_exact]; omega)
      ⟨later.final,first.widths++later.widths⟩

theorem many_final (requests : List Nat) (current : Nat) (positive : 0<current) :
    (many requests current positive).final = requests.foldl max current := by
  induction requests generalizing current with
  | nil => rfl
  | cons target rest ih => simp only [many,ih,final_exact,List.foldl_cons]

theorem many_nondecreasing (requests : List Nat) (current : Nat) (positive : 0<current) :
    current ≤ (many requests current positive).final := by
  induction requests generalizing current with
  | nil => exact le_refl _
  | cons target rest ih =>
      have later := ih (grow target current positive).final (by rw [final_exact]; omega)
      have first := final_exact target current positive
      simp only [many]
      omega

theorem many_rounds_telescope (requests : List Nat) (current : Nat) (positive : 0<current) :
    (many requests current positive).widths.length ≤ (many requests current positive).final-current := by
  induction requests generalizing current with
  | nil => simp only [many,List.length_nil,Nat.sub_self,le_refl]
  | cons target rest ih =>
      have first := rounds_by_difference target current positive
      have later := ih (grow target current positive).final (by rw [final_exact]; omega)
      have firstMonotone : current ≤ (grow target current positive).final := by rw [final_exact]; omega
      have laterMonotone := many_nondecreasing rest (grow target current positive).final (by rw [final_exact]; omega)
      simp only [many,List.length_append]
      omega

theorem many_widths_bounded (requests : List Nat) (current limit : Nat) (positive : 0<current)
    (currentBound : current ≤ limit) (requestsBound : ∀ target ∈ requests, target ≤ limit) :
    (many requests current positive).final ≤ limit ∧ ∀ width ∈ (many requests current positive).widths, width ≤ limit := by
  induction requests generalizing current with
  | nil => exact ⟨currentBound,by intro width member; cases member⟩
  | cons target rest ih =>
      have targetBound := requestsBound target List.mem_cons_self
      have firstBound : (grow target current positive).final ≤ limit := by rw [final_exact]; omega
      have later := ih (grow target current positive).final (by rw [final_exact]; omega) firstBound
        (fun next member => requestsBound next (List.mem_cons_of_mem target member))
      refine ⟨later.1,?_⟩
      intro width member
      rcases List.mem_append.mp member with first | rest
      · exact ((widths_positive target current positive width first).2).trans targetBound
      · exact later.2 width rest

theorem many_widths_sum (requests : List Nat) (current limit : Nat) (positive : 0<current)
    (currentBound : current ≤ limit) (requestsBound : ∀ target ∈ requests, target ≤ limit) :
    (many requests current positive).widths.sum ≤ limit*(limit-current) := by
  have bounded := many_widths_bounded requests current limit positive currentBound requestsBound
  have sumBound := SchoofSubtractionRowWork.sum_map_bound (many requests current positive).widths id limit bounded.2
  have rounds := many_rounds_telescope requests current positive
  have multiply := Nat.mul_le_mul_right limit (show (many requests current positive).widths.length ≤ limit-current by omega)
  simpa only [List.map_id,Nat.mul_comm] using sumBound.trans multiply

end Cryptopals.SchoofNewtonPrecisionWork
