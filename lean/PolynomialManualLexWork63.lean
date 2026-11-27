import PolynomialFinalSortWork63

set_option autoImplicit false
set_option Elab.async false

/-! Manual lexicographic comparison of the numeric factor keys. -/
namespace Cryptopals.PolynomialManualLexWork63

private theorem cons_le_cons_iff (a b : Nat) (left right : List Nat) :
    (a :: left) ≤ (b :: right) ↔
      a < b ∨ (a = b ∧ left ≤ right) := by
  simp only [le_iff_lt_or_eq, ← List.lex_lt, List.cons_lex_cons_iff,
    List.cons.injEq]
  tauto

def compareWithWork : List Nat → List Nat → Bool × Nat
  | [], _ => (true, 0)
  | _ :: _, [] => (false, 0)
  | a :: left, b :: right =>
      if a < b then (true, 1)
      else if b < a then (false, 1)
      else
        let tail := compareWithWork left right
        (tail.1, tail.2 + 1)

theorem compare_result (left right : List Nat) :
    (compareWithWork left right).1 = decide (left ≤ right) := by
  induction left generalizing right with
  | nil =>
      cases right with
      | nil => decide
      | cons head rest => simp [compareWithWork, le_iff_lt_or_eq, ← List.lex_lt]
  | cons head rest ih =>
      cases right with
      | nil => simp [compareWithWork, le_iff_lt_or_eq, ← List.lex_lt]
      | cons other tail =>
          by_cases first : head < other
          · have le : head :: rest ≤ other :: tail :=
              (cons_le_cons_iff head other rest tail).2 (Or.inl first)
            simp [compareWithWork, first, le]
          · by_cases second : other < head
            · have notLe : ¬(head :: rest ≤ other :: tail) := by
                intro le
                rcases (cons_le_cons_iff head other rest tail).1 le with lt | ⟨eq, _⟩
                · exact first lt
                · omega
              simp [compareWithWork, first, second, notLe]
            · have equal : head = other := by omega
              subst other
              by_cases tailLe : rest ≤ tail
              · have le : head :: rest ≤ head :: tail :=
                  (cons_le_cons_iff head head rest tail).2
                    (Or.inr ⟨rfl, tailLe⟩)
                simp [compareWithWork, ih, tailLe, le]
              · have notLe : ¬(head :: rest ≤ head :: tail) := by
                  intro le
                  rcases (cons_le_cons_iff head head rest tail).1 le with lt | ⟨_, h⟩
                  · omega
                  · exact tailLe h
                simp [compareWithWork, ih, tailLe, notLe]

theorem compare_steps_le_left_length (left right : List Nat) :
    (compareWithWork left right).2 ≤ left.length := by
  induction left generalizing right with
  | nil => simp [compareWithWork]
  | cons head rest ih =>
      cases right with
      | nil => simp [compareWithWork]
      | cons other tail =>
          by_cases first : head < other
          · simp [compareWithWork, first]
          · by_cases second : other < head
            · simp [compareWithWork, first, second]
            · have bound := ih tail
              simp [compareWithWork, first, second]
              omega

theorem numeric_key_length (words : List GF128Bit.Word) :
    (PolynomialHexOrder63.numericKey words).length = words.length + 1 := by
  simp [PolynomialHexOrder63.numericKey]

theorem entry_key_length (entry : PolynomialNormalization63.Entry) :
    (PolynomialFinalSort63.key entry).length = entry.1.length + 1 := by
  exact numeric_key_length entry.1

private theorem member_length_le_weight
    (entries : List SquareFreeDegreeBudget63.Entry) :
    (∀ entry ∈ entries, SquareFreeSource63.Good entry) →
    ∀ target ∈ entries,
      target.1.length ≤ SquareFreeDegreeBudget63.weight entries + 1 := by
  induction entries with
  | nil =>
      intro _ target member
      cases member
  | cons head rest ih =>
      intro good target member
      have first := good head List.mem_cons_self
      have later : ∀ entry ∈ rest, SquareFreeSource63.Good entry :=
        fun entry mem => good entry (List.mem_cons_of_mem _ mem)
      rcases List.mem_cons.mp member with same | inRest
      · subst target
        have degreePositive := first.2.2.2.1
        have exponentPositive := first.2.2.2.2
        have lengthEq := SquareFreeDegreeBudget63.entry_length head first
        have lengthPositive : 0 < head.1.length := by omega
        have factor : head.1.length - 1 ≤
            head.2 * (head.1.length - 1) := by
          simpa only [Nat.mul_comm] using
            Nat.le_mul_of_pos_right (head.1.length - 1) exponentPositive
        simp only [SquareFreeDegreeBudget63.weight]
        omega
      · have bound := ih later target inRest
        simp only [SquareFreeDegreeBudget63.weight]
        omega

theorem factor_key_length_le_degree_add_two
    (value : List GF128Bit.Word) (nonempty : GF128WordPolynomial.trimWords value ≠ [])
    (entry : PolynomialNormalization63.Entry)
    (member : entry ∈ PolynomialNormalization63.factors value nonempty) :
    (PolynomialFinalSort63.key entry).length ≤
      (GF128WordPolynomial.denote value).natDegree + 2 := by
  rw [entry_key_length]
  have bound := member_length_le_weight
    (PolynomialNormalization63.factors value nonempty)
    (PolynomialNormalization63.factors_good value nonempty) entry member
  rw [PolynomialNormalization63.factors_weight value nonempty] at bound
  omega

theorem factor_compare_steps_le_degree_add_two
    (value : List GF128Bit.Word) (nonempty : GF128WordPolynomial.trimWords value ≠ [])
    (left right : PolynomialNormalization63.Entry)
    (member : left ∈ PolynomialNormalization63.factors value nonempty) :
    (compareWithWork (PolynomialFinalSort63.key left)
      (PolynomialFinalSort63.key right)).2 ≤
      (GF128WordPolynomial.denote value).natDegree + 2 := by
  exact (compare_steps_le_left_length _ _).trans
    (factor_key_length_le_degree_add_two value nonempty left member)

def manualInsert (entry : PolynomialNormalization63.Entry) :
    List PolynomialNormalization63.Entry → List PolynomialNormalization63.Entry
  | [] => [entry]
  | head :: rest =>
      if (compareWithWork (PolynomialFinalSort63.key entry)
          (PolynomialFinalSort63.key head)).1 then
        entry :: head :: rest
      else head :: manualInsert entry rest

theorem manual_insert_eq_source (entry : PolynomialNormalization63.Entry)
    (entries : List PolynomialNormalization63.Entry) :
    manualInsert entry entries = PolynomialFinalSort63.insert entry entries := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      have compared := compare_result (PolynomialFinalSort63.key entry)
        (PolynomialFinalSort63.key head)
      by_cases ordered : PolynomialFinalSort63.key entry ≤
          PolynomialFinalSort63.key head
      · simp [manualInsert, PolynomialFinalSort63.insert, compared, ordered]
      · simp [manualInsert, PolynomialFinalSort63.insert, compared, ordered, ih]

def manualSort : List PolynomialNormalization63.Entry →
    List PolynomialNormalization63.Entry
  | [] => []
  | head :: rest => manualInsert head (manualSort rest)

theorem manual_sort_eq_source (entries : List PolynomialNormalization63.Entry) :
    manualSort entries = PolynomialFinalSort63.sort entries := by
  induction entries with
  | nil => rfl
  | cons head rest ih =>
      simp only [manualSort, PolynomialFinalSort63.sort]
      rw [manual_insert_eq_source, ih]

theorem manual_factor_sort_eq_source (value : List GF128Bit.Word)
    (nonempty : GF128WordPolynomial.trimWords value ≠ []) :
    manualSort (PolynomialNormalization63.factors value nonempty) =
      (PolynomialFinalSort63.factorNonzero value nonempty).entries := by
  rw [manual_sort_eq_source, PolynomialFinalSort63.factorNonzero,
    PolynomialNormalization63.factorNonzero]

/-! The following cost counts each inspected pair of numeric-key components.
It follows the actual recursive insertion-sort schedule. -/
def insertScan (entry : PolynomialNormalization63.Entry) :
    List PolynomialNormalization63.Entry → Nat
  | [] => 0
  | head :: rest =>
      let comparison := compareWithWork (PolynomialFinalSort63.key entry)
        (PolynomialFinalSort63.key head)
      if comparison.1 then comparison.2
      else comparison.2 + insertScan entry rest

theorem insert_scan_le_key_length_mul_comparisons
    (entry : PolynomialNormalization63.Entry)
    (entries : List PolynomialNormalization63.Entry) :
    insertScan entry entries ≤
      (PolynomialFinalSort63.key entry).length *
        (PolynomialFinalSortWork63.insertWithWork entry entries).comparisons := by
  induction entries with
  | nil => simp [insertScan, PolynomialFinalSortWork63.insertWithWork]
  | cons head rest ih =>
      let comparison := compareWithWork (PolynomialFinalSort63.key entry)
        (PolynomialFinalSort63.key head)
      have bounded : comparison.2 ≤ (PolynomialFinalSort63.key entry).length :=
        compare_steps_le_left_length _ _
      have same : comparison.1 =
          decide (PolynomialFinalSort63.key entry ≤ PolynomialFinalSort63.key head) :=
        compare_result _ _
      by_cases ordered : PolynomialFinalSort63.key entry ≤
          PolynomialFinalSort63.key head
      · have branch : comparison.1 = true := by simpa [ordered] using same
        simp only [insertScan, PolynomialFinalSortWork63.insertWithWork]
        simp [comparison, branch, ordered]
        exact bounded
      · have branch : comparison.1 = false := by simpa [ordered] using same
        have bounded' :
            (compareWithWork (PolynomialFinalSort63.key entry)
              (PolynomialFinalSort63.key head)).2 ≤
              (PolynomialFinalSort63.key entry).length := by
          simpa only [comparison] using bounded
        simp only [insertScan, PolynomialFinalSortWork63.insertWithWork]
        simp [comparison, branch, ordered, Nat.mul_add]
        omega

def sortScan : List PolynomialNormalization63.Entry → Nat
  | [] => 0
  | head :: rest =>
      sortScan rest +
        insertScan head (PolynomialFinalSortWork63.sortWithWork rest).entries

theorem sort_scan_le_key_length_mul_comparisons
    (entries : List PolynomialNormalization63.Entry) (keyLimit : Nat)
    (allKeys : ∀ entry ∈ entries,
      (PolynomialFinalSort63.key entry).length ≤ keyLimit) :
    sortScan entries ≤
      keyLimit * (PolynomialFinalSortWork63.sortWithWork entries).comparisons := by
  induction entries with
  | nil => simp [sortScan, PolynomialFinalSortWork63.sortWithWork]
  | cons head rest ih =>
      have tailKeys : ∀ entry ∈ rest,
          (PolynomialFinalSort63.key entry).length ≤ keyLimit := by
        intro entry member
        exact allKeys entry (List.mem_cons_of_mem head member)
      have headKey : (PolynomialFinalSort63.key head).length ≤ keyLimit :=
        allKeys head (List.mem_cons_self ..)
      have tailBound := ih tailKeys
      have insertBound := insert_scan_le_key_length_mul_comparisons head
        (PolynomialFinalSortWork63.sortWithWork rest).entries
      have insertLimit : insertScan head
          (PolynomialFinalSortWork63.sortWithWork rest).entries ≤
          keyLimit * (PolynomialFinalSortWork63.insertWithWork head
            (PolynomialFinalSortWork63.sortWithWork rest).entries).comparisons :=
        insertBound.trans (Nat.mul_le_mul_right _ headKey)
      change sortScan rest + insertScan head
          (PolynomialFinalSortWork63.sortWithWork rest).entries ≤
        keyLimit * ((PolynomialFinalSortWork63.sortWithWork rest).comparisons +
          (PolynomialFinalSortWork63.insertWithWork head
            (PolynomialFinalSortWork63.sortWithWork rest).entries).comparisons)
      rw [Nat.mul_add]
      exact Nat.add_le_add tailBound insertLimit

theorem factor_sort_scan_le_degree_bound (value : List GF128Bit.Word)
    (nonempty : GF128WordPolynomial.trimWords value ≠ []) :
    sortScan (PolynomialNormalization63.factors value nonempty) ≤
      ((GF128WordPolynomial.denote value).natDegree + 2) *
        ((GF128WordPolynomial.denote value).natDegree *
          (GF128WordPolynomial.denote value).natDegree) := by
  let entries := PolynomialNormalization63.factors value nonempty
  let degree := (GF128WordPolynomial.denote value).natDegree
  have keyBound : ∀ entry ∈ entries,
      (PolynomialFinalSort63.key entry).length ≤ degree + 2 := by
    intro entry member
    exact factor_key_length_le_degree_add_two value nonempty entry member
  calc
    sortScan entries ≤ (degree + 2) *
        (PolynomialFinalSortWork63.sortWithWork entries).comparisons :=
      sort_scan_le_key_length_mul_comparisons entries (degree + 2) keyBound
    _ ≤ (degree + 2) * (degree * degree) :=
      Nat.mul_le_mul_left _
        (PolynomialFinalSortWork63.factor_sort_comparisons_le_degree_square
          value nonempty)

/-! `numericKey` traverses the input once for `length`, once for `map`,
and builds the leading length cell. This work counts those visits/cells. -/
def keyBuildWork (entry : PolynomialNormalization63.Entry) : Nat :=
  2 * entry.1.length + 1

theorem key_build_work_le_twice_key_length
    (entry : PolynomialNormalization63.Entry) :
    keyBuildWork entry ≤ 2 * (PolynomialFinalSort63.key entry).length := by
  rw [entry_key_length]
  simp only [keyBuildWork]
  omega

def insertBuildWork (entry : PolynomialNormalization63.Entry) :
    List PolynomialNormalization63.Entry → Nat
  | [] => 0
  | head :: rest =>
      let current := keyBuildWork entry + keyBuildWork head
      if PolynomialFinalSort63.key entry ≤ PolynomialFinalSort63.key head then
        current
      else current + insertBuildWork entry rest

theorem insert_build_work_le_four_mul_key_limit_mul_comparisons
    (entry : PolynomialNormalization63.Entry)
    (entries : List PolynomialNormalization63.Entry) (keyLimit : Nat)
    (entryBound : (PolynomialFinalSort63.key entry).length ≤ keyLimit)
    (allKeys : ∀ head ∈ entries,
      (PolynomialFinalSort63.key head).length ≤ keyLimit) :
    insertBuildWork entry entries ≤
      (4 * keyLimit) *
        (PolynomialFinalSortWork63.insertWithWork entry entries).comparisons := by
  induction entries with
  | nil => simp [insertBuildWork, PolynomialFinalSortWork63.insertWithWork]
  | cons head rest ih =>
      have headBound := allKeys head (List.mem_cons_self ..)
      have tailKeys : ∀ e ∈ rest,
          (PolynomialFinalSort63.key e).length ≤ keyLimit := by
        intro e member
        exact allKeys e (List.mem_cons_of_mem head member)
      have currentBound : keyBuildWork entry + keyBuildWork head ≤
          4 * keyLimit := by
        have a := key_build_work_le_twice_key_length entry
        have b := key_build_work_le_twice_key_length head
        omega
      by_cases ordered : PolynomialFinalSort63.key entry ≤
          PolynomialFinalSort63.key head
      · simp only [insertBuildWork, PolynomialFinalSortWork63.insertWithWork]
        simp [ordered]
        exact currentBound
      · have tailBound := ih tailKeys
        simp only [insertBuildWork, PolynomialFinalSortWork63.insertWithWork]
        simp [ordered, Nat.mul_add]
        omega

def sortBuildWork : List PolynomialNormalization63.Entry → Nat
  | [] => 0
  | head :: rest =>
      sortBuildWork rest +
        insertBuildWork head
          (PolynomialFinalSortWork63.sortWithWork rest).entries

theorem sort_build_work_le_four_mul_key_limit_mul_comparisons
    (entries : List PolynomialNormalization63.Entry) (keyLimit : Nat)
    (allKeys : ∀ entry ∈ entries,
      (PolynomialFinalSort63.key entry).length ≤ keyLimit) :
    sortBuildWork entries ≤
      (4 * keyLimit) *
        (PolynomialFinalSortWork63.sortWithWork entries).comparisons := by
  induction entries with
  | nil => simp [sortBuildWork, PolynomialFinalSortWork63.sortWithWork]
  | cons head rest ih =>
      have tailKeys : ∀ entry ∈ rest,
          (PolynomialFinalSort63.key entry).length ≤ keyLimit := by
        intro entry member
        exact allKeys entry (List.mem_cons_of_mem head member)
      have headBound : (PolynomialFinalSort63.key head).length ≤ keyLimit :=
        allKeys head (List.mem_cons_self ..)
      have sortedKeys : ∀ entry ∈
          (PolynomialFinalSortWork63.sortWithWork rest).entries,
          (PolynomialFinalSort63.key entry).length ≤ keyLimit := by
        intro entry member
        rw [PolynomialFinalSortWork63.sort_with_work_result] at member
        exact tailKeys entry
          ((PolynomialFinalSort63.sort_perm rest).mem_iff.mp member)
      have tailBound := ih tailKeys
      have insertBound :=
        insert_build_work_le_four_mul_key_limit_mul_comparisons head
          (PolynomialFinalSortWork63.sortWithWork rest).entries keyLimit
          headBound sortedKeys
      change sortBuildWork rest + insertBuildWork head
          (PolynomialFinalSortWork63.sortWithWork rest).entries ≤
        (4 * keyLimit) *
          ((PolynomialFinalSortWork63.sortWithWork rest).comparisons +
            (PolynomialFinalSortWork63.insertWithWork head
              (PolynomialFinalSortWork63.sortWithWork rest).entries).comparisons)
      rw [Nat.mul_add]
      exact Nat.add_le_add tailBound insertBound

theorem factor_sort_scan_and_build_le_degree_bound
    (value : List GF128Bit.Word)
    (nonempty : GF128WordPolynomial.trimWords value ≠ []) :
    sortScan (PolynomialNormalization63.factors value nonempty) +
      sortBuildWork (PolynomialNormalization63.factors value nonempty) ≤
      (5 * ((GF128WordPolynomial.denote value).natDegree + 2)) *
        ((GF128WordPolynomial.denote value).natDegree *
          (GF128WordPolynomial.denote value).natDegree) := by
  let entries := PolynomialNormalization63.factors value nonempty
  let degree := (GF128WordPolynomial.denote value).natDegree
  have keys : ∀ entry ∈ entries,
      (PolynomialFinalSort63.key entry).length ≤ degree + 2 := by
    intro entry member
    exact factor_key_length_le_degree_add_two value nonempty entry member
  have scan := sort_scan_le_key_length_mul_comparisons entries (degree + 2) keys
  have build := sort_build_work_le_four_mul_key_limit_mul_comparisons
    entries (degree + 2) keys
  have count := PolynomialFinalSortWork63.factor_sort_comparisons_le_degree_square
    value nonempty
  calc
    sortScan entries + sortBuildWork entries ≤
        (5 * (degree + 2)) *
          (PolynomialFinalSortWork63.sortWithWork entries).comparisons := by
      nlinarith
    _ ≤ (5 * (degree + 2)) * (degree * degree) :=
      Nat.mul_le_mul_left _ count

end Cryptopals.PolynomialManualLexWork63
