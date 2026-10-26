import SchoofRecurrenceCover

set_option autoImplicit false

/-! The value-independent projection of a successful depth-first memoized
recurrence. An insertion follows all child reads. Finite fuel is a proof
device; the source entry uses root+1 and never exhausts it. -/
namespace Cryptopals.SchoofMemoScheduleWork

open SchoofRecurrenceSchedule SchoofRecurrenceCover

structure Report where
  cache : Finset Nat
  misses : Nat
  reads : Nat

def idle (cache : Finset Nat) : Report := ⟨cache,0,0⟩

def walk (step : Nat → Finset Nat → Report) : List Nat → Finset Nat → Report
  | [], cache => idle cache
  | index::rest, cache =>
      let first := step index cache
      let later := walk step rest first.cache
      ⟨later.cache,first.misses+later.misses,first.reads+later.reads⟩

def run (route : Route) : Nat → Nat → Finset Nat → Report
  | 0, _, cache => idle cache
  | fuel+1, n, cache =>
      if n ∈ cache then ⟨cache,0,1⟩ else
        let after := walk (run route fuel) (children route n) cache
        ⟨insert n after.cache,after.misses+1,after.reads+1⟩

structure Accounting (allowed : Nat → Prop) (initial : Finset Nat)
    (report : Report) (overhead : Nat) : Prop where
  retained : initial ⊆ report.cache
  newKeys : ∀ key ∈ report.cache, key ∈ initial ∨ allowed key
  growth : report.cache.card = initial.card+report.misses
  readLower : report.misses ≤ report.reads
  readUpper : report.reads ≤ 7*report.misses+overhead

theorem accounting_mono (p q : Nat → Prop) (initial : Finset Nat)
    (report : Report) (overhead : Nat) (law : Accounting p initial report overhead)
    (implies : ∀ key, p key → q key) : Accounting q initial report overhead := by
  refine ⟨law.retained,?_,law.growth,law.readLower,law.readUpper⟩
  intro key member
  rcases law.newKeys key member with old | fresh
  · exact Or.inl old
  · exact Or.inr (implies key fresh)

theorem walk_accounting (allowed : Nat → Prop)
    (step : Nat → Finset Nat → Report) (indices : List Nat)
    (law : ∀ index ∈ indices, ∀ initial, Accounting allowed initial (step index initial) 1)
    (initial : Finset Nat) :
    Accounting allowed initial (walk step indices initial) indices.length := by
  induction indices generalizing initial with
  | nil =>
      exact ⟨fun _ h => h,fun _ h => Or.inl h,by simp [walk,idle],
        by simp [walk,idle],by simp [walk,idle]⟩
  | cons first rest ih =>
      have head := law first (by simp only [List.mem_cons, true_or]) initial
      have tail := ih (fun index member => law index (List.mem_cons_of_mem first member))
        (step first initial).cache
      refine ⟨?_,?_,?_,?_,?_⟩
      · exact fun key member => tail.retained (head.retained member)
      · intro key member
        rcases tail.newKeys key member with middle | fresh
        · exact head.newKeys key middle
        · exact Or.inr fresh
      · change (walk step rest (step first initial).cache).cache.card =
          initial.card+((step first initial).misses+
            (walk step rest (step first initial).cache).misses)
        rw [tail.growth,head.growth]
        omega
      · change (step first initial).misses+
          (walk step rest (step first initial).cache).misses ≤
          (step first initial).reads+(walk step rest (step first initial).cache).reads
        exact Nat.add_le_add head.readLower tail.readLower
      · change (step first initial).reads+
          (walk step rest (step first initial).cache).reads ≤
          7*((step first initial).misses+
            (walk step rest (step first initial).cache).misses)+(first::rest).length
        have h := head.readUpper
        have t := tail.readUpper
        simp only [List.length_cons]
        omega

theorem run_accounting (route : Route) (fuel n : Nat) (initial : Finset Nat) :
    Accounting (fun key => key ≤ n) initial (run route fuel n initial) 1 := by
  induction fuel generalizing n initial with
  | zero =>
      exact ⟨fun _ h => h,fun _ h => Or.inl h,by simp [run,idle],
        by simp [run,idle],by simp [run,idle]⟩
  | succ fuel ih =>
      by_cases hit : n ∈ initial
      · simp only [run,ite_eq_left hit]
        exact ⟨fun _ h => h,fun _ h => Or.inl h,by change initial.card=initial.card+0; omega,
          by change 0 ≤ 1; omega,by change 1 ≤ 7*0+1; omega⟩
      · have after := walk_accounting (fun key => key < n) (run route fuel)
          (children route n) (fun child member state =>
            accounting_mono _ _ _ _ _ (ih child state)
              (fun key bounded => Nat.lt_of_le_of_lt bounded
                (child_descends route n child member))) initial
        have fresh : n ∉ (walk (run route fuel) (children route n) initial).cache := by
          intro member
          rcases after.newKeys n member with old | smaller
          · exact hit old
          · omega
        simp only [run,ite_eq_right hit]
        refine ⟨?_,?_,?_,?_,?_⟩
        · exact fun key member => Finset.mem_insert_of_mem (after.retained member)
        · intro key member
          rcases Finset.mem_insert.mp member with same | old
          · exact Or.inr (by omega)
          · rcases after.newKeys key old with old | smaller
            · exact Or.inl old
            · exact Or.inr (by omega)
        · change (insert n (walk (run route fuel) (children route n) initial).cache).card =
            initial.card+((walk (run route fuel) (children route n) initial).misses+1)
          rw [Finset.card_insert_of_notMem fresh,after.growth]
          omega
        · change (walk (run route fuel) (children route n) initial).misses+1 ≤
            (walk (run route fuel) (children route n) initial).reads+1
          have := after.readLower
          omega
        · change (walk (run route fuel) (children route n) initial).reads+1 ≤
            7*((walk (run route fuel) (children route n) initial).misses+1)+1
          have := after.readUpper
          have := children_length_bound route n
          omega

theorem walk_new_keys (allowed : Finset Nat)
    (step : Nat → Finset Nat → Report) (indices : List Nat)
    (law : ∀ index ∈ indices, ∀ initial,
      (step index initial).cache ⊆ initial ∪ allowed)
    (initial : Finset Nat) :
    (walk step indices initial).cache ⊆ initial ∪ allowed := by
  induction indices generalizing initial with
  | nil => exact Finset.subset_union_left
  | cons first rest ih =>
      have head := law first (by simp) initial
      have tail := ih (fun index member => law index (List.mem_cons_of_mem first member))
        (step first initial).cache
      intro key member
      rcases Finset.mem_union.mp (tail member) with middle | fresh
      · exact head middle
      · exact Finset.mem_union_right _ fresh

theorem run_new_keys (route : Route) (allowed : Finset Nat)
    (closed : ∀ parent ∈ allowed, ∀ child ∈ children route parent, child ∈ allowed)
    (fuel n : Nat) (initial : Finset Nat) (root : n ∈ allowed) :
    (run route fuel n initial).cache ⊆ initial ∪ allowed := by
  induction fuel generalizing n initial with
  | zero => exact Finset.subset_union_left
  | succ fuel ih =>
      by_cases hit : n ∈ initial
      · simpa only [run,ite_eq_left hit] using
          (Finset.subset_union_left : initial ⊆ initial ∪ allowed)
      · have after := walk_new_keys allowed (run route fuel) (children route n)
          (fun child member state => ih child state
            (closed n root child member)) initial
        simp only [run,ite_eq_right hit]
        intro key member
        rcases Finset.mem_insert.mp member with same | old
        · exact Finset.mem_union_right _ (by simpa only [same] using root)
        · exact after old

theorem run_cache_bound (route : Route) (fuel n : Nat) (initial : Finset Nat) :
    (run route fuel n initial).cache ⊆ initial ∪ cover n :=
  run_new_keys route (cover n) (fun parent member child edge =>
    dependency_closed route n parent child member edge) fuel n initial (root_member n)

theorem misses_bound (route : Route) (fuel n : Nat) (initial : Finset Nat) :
    (run route fuel n initial).misses ≤ 9*(n.size+1) := by
  have growth := (run_accounting route fuel n initial).growth
  have bound := Finset.card_le_card (run_cache_bound route fuel n initial)
  have unionBound := Finset.card_union_le initial (cover n)
  have coverBound := cover_card n
  omega

theorem reads_bound (route : Route) (fuel n : Nat) (initial : Finset Nat) :
    (run route fuel n initial).reads ≤ 63*(n.size+1)+1 := by
  have bound := (run_accounting route fuel n initial).readUpper
  have misses := misses_bound route fuel n initial
  omega

theorem final_cache_bound (route : Route) (fuel n : Nat) (initial : Finset Nat) :
    (run route fuel n initial).cache.card ≤ initial.card+9*(n.size+1) := by
  have growth := (run_accounting route fuel n initial).growth
  have misses := misses_bound route fuel n initial
  omega

def hits (report : Report) : Nat := report.reads-report.misses

theorem hits_and_misses (route : Route) (fuel n : Nat) (initial : Finset Nat) :
    hits (run route fuel n initial)+(run route fuel n initial).misses =
      (run route fuel n initial).reads := by
  unfold hits
  have := (run_accounting route fuel n initial).readLower
  omega

theorem cached_root_exact (route : Route) (fuel n : Nat) (initial : Finset Nat)
    (hit : n ∈ initial) :
    run route (fuel+1) n initial = ⟨initial,0,1⟩ := by
  simp only [run,ite_eq_left hit]

theorem entry_fuel_sufficient (route : Route) (n child fuel : Nat)
    (enough : n < fuel) (member : child ∈ children route n) :
    child < fuel-1 := by
  have := child_descends route n child member
  omega

end Cryptopals.SchoofMemoScheduleWork
