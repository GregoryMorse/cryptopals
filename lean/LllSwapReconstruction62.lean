import LllReductionState62

set_option autoImplicit false

/-! Change of orthogonal coordinates for an adjacent LLL swap, and the
literal source coefficient table update. No norm or probabilistic premise
is needed for these reconstruction identities. -/
namespace Cryptopals.LllSwapReconstruction62

open LllGramSchmidtUpdates62 LllReductionState62

def swapVectors {m n : Nat} (vectors : Fin m → Vector n) (left right : Fin m)
    (oldMu newMu : Rat) : Fin m → Vector n := fun i =>
  let first := vectors right + oldMu • vectors left
  if i = left then first
  else if i = right then vectors left - newMu • first else vectors i

def changeWeights {m : Nat} (weights : Fin m → Rat) (left right : Fin m)
    (oldMu newMu : Rat) : Fin m → Rat := fun i =>
  if i = left then weights right + newMu * (weights left - oldMu * weights right)
  else if i = right then weights left - oldMu * weights right else weights i

def swapMu {m : Nat} (mu : Fin m → Fin m → Rat) (left right : Fin m)
    (newMu : Rat) : Fin m → Fin m → Rat := fun i j =>
  if i = left then if j < left then mu right j else mu i j
  else if i = right then
    if j < left then mu left j else if j = left then newMu else mu i j
  else if right < i then
    if j = right then mu i left - mu right left * mu i right
    else if j = left then mu i right + newMu * (mu i left - mu right left * mu i right)
    else mu i j
  else mu i j

theorem combination_split_two {m n : Nat} (weights : Fin m → Rat)
    (vectors : Fin m → Vector n) (left right : Fin m) (different : left ≠ right) :
    combination weights vectors = weights left • vectors left + weights right • vectors right +
      ∑ i : Fin m, if i ≠ left ∧ i ≠ right then weights i • vectors i else 0 := by
  have term (i : Fin m) : weights i • vectors i =
      (if i = left then weights left • vectors left else 0) +
      (if i = right then weights right • vectors right else 0) +
      (if i ≠ left ∧ i ≠ right then weights i • vectors i else 0) := by
    by_cases first : i = left
    · subst i
      simp [different]
    · by_cases second : i = right
      · subst i
        simp [first]
      · simp [first, second]
  unfold combination
  calc
    _ = ∑ i : Fin m,
        ((if i = left then weights left • vectors left else 0) +
          (if i = right then weights right • vectors right else 0) +
          (if i ≠ left ∧ i ≠ right then weights i • vectors i else 0)) :=
      Finset.sum_congr rfl (fun i _ => term i)
    _ = _ := by
      simp only [Finset.sum_add_distrib, Finset.sum_ite_eq', Finset.mem_univ, ite_true]

theorem swap_two_terms {n : Nat} (u v : Vector n) (a b oldMu newMu : Rat) :
    a • u + b • v =
      (b + newMu * (a - oldMu * b)) • (v + oldMu • u) +
      (a - oldMu * b) • (u - newMu • (v + oldMu • u)) := by
  funext column
  simp only [Pi.add_apply, Pi.smul_apply, Pi.sub_apply, smul_eq_mul]
  ring

theorem swapped_combination {m n : Nat} (weights : Fin m → Rat)
    (vectors : Fin m → Vector n) (left right : Fin m) (oldMu newMu : Rat)
    (different : left ≠ right) :
    combination (changeWeights weights left right oldMu newMu)
      (swapVectors vectors left right oldMu newMu) = combination weights vectors := by
  rw [combination_split_two _ _ left right different,
    combination_split_two weights vectors left right different]
  have remainder :
      (∑ i : Fin m, if i ≠ left ∧ i ≠ right then
        changeWeights weights left right oldMu newMu i •
          swapVectors vectors left right oldMu newMu i else 0) =
      ∑ i : Fin m, if i ≠ left ∧ i ≠ right then weights i • vectors i else 0 := by
    apply Finset.sum_congr rfl
    intro i _
    by_cases outside : i ≠ left ∧ i ≠ right
    · simp only [outside, changeWeights, swapVectors, ite_false]
    · simp only [outside, ite_false]
  rw [remainder]
  congr 1
  simp only [changeWeights, swapVectors, ite_true, different.symm, ite_false]
  exact (swap_two_terms (vectors left) (vectors right) (weights left) (weights right) oldMu newMu).symm

theorem source_triangular_swap {m : Nat} (mu : Fin m → Fin m → Rat)
    (left right row column : Fin m) (newMu : Rat)
    (adjacent : right.val = left.val + 1) :
    triangular (swapMu mu left right newMu) row column =
      changeWeights (triangular mu (Equiv.swap left right row)) left right
        (mu right left) newMu column := by
  have before : left < right := by omega
  have different : left ≠ right := ne_of_lt before
  have notReverse : ¬right < left := not_lt_of_gt before
  by_cases firstRow : row = left
  · subst row
    by_cases firstColumn : column = left
    · subst column
      simp [triangular, changeWeights, before]
    · by_cases secondColumn : column = right
      · subst column
        simp [triangular, changeWeights, notReverse, before, different.symm]
      · by_cases earlier : column < left
        · have belowRight : column < right := lt_trans earlier before
          simp [triangular, swapMu, changeWeights, earlier, belowRight, firstColumn, secondColumn]
        · have afterRight : right < column := by omega
          simp [triangular, changeWeights, earlier, firstColumn, secondColumn, not_lt_of_gt afterRight]
  · by_cases secondRow : row = right
    · subst row
      by_cases firstColumn : column = left
      · subst column
        simp [triangular, swapMu, changeWeights, notReverse, before, different.symm]
      · by_cases secondColumn : column = right
        · subst column
          simp [triangular, changeWeights, notReverse, different.symm]
        · by_cases earlier : column < left
          · have belowRight : column < right := lt_trans earlier before
            simp [triangular, swapMu, changeWeights, different.symm, earlier, belowRight, firstColumn,
              secondColumn]
          · have afterRight : right < column := by omega
            simp [triangular, changeWeights, earlier, firstColumn, secondColumn, not_lt_of_gt afterRight]
    · have unchanged : Equiv.swap left right row = row := Equiv.swap_apply_of_ne_of_ne firstRow secondRow
      rw [unchanged]
      by_cases later : right < row
      · have leftBelow : left < row := lt_trans before later
        by_cases firstColumn : column = left
        · subst column
          simp [triangular, swapMu, changeWeights, firstRow, secondRow, later, leftBelow, different]
        · by_cases secondColumn : column = right
          · subst column
            simp [triangular, swapMu, changeWeights, different.symm, firstRow, secondRow, later, leftBelow]
          · simp [triangular, swapMu, changeWeights, firstRow, secondRow, later, firstColumn, secondColumn]
      · have earlier : row < left := by omega
        have beforeRight : row < right := lt_trans earlier before
        by_cases firstColumn : column = left
        · subst column
          simp [triangular, changeWeights, later, not_lt_of_gt earlier, ne_of_gt earlier,
            ne_of_gt beforeRight]
        · by_cases secondColumn : column = right
          · subst column
            simp [triangular, changeWeights, different.symm, later, not_lt_of_gt earlier, ne_of_gt earlier,
              ne_of_gt beforeRight]
          · simp [triangular, swapMu, changeWeights, firstRow, secondRow, later, firstColumn, secondColumn]

end Cryptopals.LllSwapReconstruction62
