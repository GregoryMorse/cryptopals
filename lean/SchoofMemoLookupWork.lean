import SchoofMemoScheduleWork

set_option autoImplicit false

/-! Deterministic cache work, independent of polynomial arithmetic.
The manual reference is a list scan. The source dictionaries keep their
efficient implementation; no assertion about their internal allocator or
hashing behavior is needed for this explicit reference-work bound. -/
namespace Cryptopals.SchoofMemoLookupWork

open SchoofRecurrenceSchedule SchoofMemoScheduleWork

structure Lookup where
  found : Bool
  probes : Nat
  cost : Nat

def probeCost (left right : Nat) : Nat := (left.size+right.size+1)^2+2

def probeBudget (bits : Nat) : Nat := (2*bits+1)^2+2

def lookup (n : Nat) : List Nat → Lookup
  | [] => ⟨false,0,1⟩
  | key::rest =>
      if n=key then ⟨true,1,probeCost n key+1⟩ else
        let later := lookup n rest
        ⟨later.found,later.probes+1,later.cost+probeCost n key⟩

theorem lookup_meaning (n : Nat) (cache : List Nat) :
    (lookup n cache).found=true ↔ n ∈ cache := by
  induction cache with
  | nil => simp [lookup]
  | cons first rest ih =>
      by_cases same : n=first
      · simp [lookup,same]
      · rw [lookup,ite_eq_right same]
        simpa only [List.mem_cons,same,false_or] using ih

theorem lookup_probes (n : Nat) (cache : List Nat) :
    (lookup n cache).probes ≤ cache.length := by
  induction cache with
  | nil => simp [lookup]
  | cons first rest ih =>
      by_cases same : n=first
      · simp [lookup,same]
      · rw [lookup,ite_eq_right same]
        change (lookup n rest).probes+1 ≤ rest.length+1
        omega

theorem probe_cost_bound (n key bits : Nat) (left : n.size ≤ bits)
    (right : key.size ≤ bits) : probeCost n key ≤ probeBudget bits := by
  unfold probeCost probeBudget
  have sizes : n.size+key.size+1 ≤ 2*bits+1 := by omega
  have square := Nat.pow_le_pow_left sizes 2
  omega

theorem lookup_cost_bound (n bits : Nat) (cache : List Nat) (root : n.size ≤ bits)
    (bounded : ∀ key ∈ cache, key.size ≤ bits) :
    (lookup n cache).cost ≤ cache.length*probeBudget bits+1 := by
  induction cache with
  | nil => simp [lookup]
  | cons first rest ih =>
      have probe := probe_cost_bound n first bits root (bounded first (by simp))
      by_cases same : n=first
      · simp only [lookup,ite_eq_left same,List.length_cons]
        have extra := Nat.le_mul_of_pos_left (probeBudget bits) (by omega : 0 < rest.length+1)
        omega
      · have tail := ih (fun key member => bounded key (List.mem_cons_of_mem first member))
        simp only [lookup,ite_eq_right same,List.length_cons,Nat.add_mul,Nat.one_mul]
        omega

def walkCost (step : Nat → Finset Nat → Report) (cost : Nat → Finset Nat → Nat) :
    List Nat → Finset Nat → Nat
  | [], _ => 0
  | index::rest, cache =>
      cost index cache+walkCost step cost rest (step index cache).cache

def cost (route : Route) (probe insertion : Nat) : Nat → Nat → Finset Nat → Nat
  | 0, _, _ => 0
  | fuel+1, n, cache =>
      cache.card*probe+1+
        if n ∈ cache then 0 else
          walkCost (run route fuel) (cost route probe insertion fuel)
            (children route n) cache+insertion

theorem walk_retained (step : Nat → Finset Nat → Report) (indices : List Nat)
    (monotone : ∀ index ∈ indices, ∀ cache, cache ⊆ (step index cache).cache)
    (cache : Finset Nat) : cache ⊆ (walk step indices cache).cache := by
  induction indices generalizing cache with
  | nil => exact fun _ h => h
  | cons first rest ih =>
      exact Finset.Subset.trans (monotone first (by simp) cache)
        (ih (fun index member => monotone index (List.mem_cons_of_mem first member))
          (step first cache).cache)

theorem walk_cost_bound (step : Nat → Finset Nat → Report)
    (work : Nat → Finset Nat → Nat) (probe insertion : Nat) (indices : List Nat)
    (monotone : ∀ index ∈ indices, ∀ cache, cache ⊆ (step index cache).cache)
    (law : ∀ index ∈ indices, ∀ cache,
      work index cache ≤ (step index cache).reads*((step index cache).cache.card*probe+1)+
        (step index cache).misses*insertion)
    (cache : Finset Nat) :
    walkCost step work indices cache ≤
      (walk step indices cache).reads*((walk step indices cache).cache.card*probe+1)+
        (walk step indices cache).misses*insertion := by
  induction indices generalizing cache with
  | nil => simp [walkCost,walk,idle]
  | cons first rest ih =>
      have head := law first (by simp) cache
      have tail := ih
        (fun index member => monotone index (List.mem_cons_of_mem first member))
        (fun index member => law index (List.mem_cons_of_mem first member))
        (step first cache).cache
      have retained := walk_retained step rest
        (fun index member => monotone index (List.mem_cons_of_mem first member))
        (step first cache).cache
      have cardinal := Finset.card_le_card retained
      have base := Nat.mul_le_mul_right probe cardinal
      have enlarged := Nat.mul_le_mul_left (step first cache).reads (Nat.add_le_add_right base 1)
      change work first cache+walkCost step work rest (step first cache).cache ≤
        ((step first cache).reads+(walk step rest (step first cache).cache).reads)*
          ((walk step rest (step first cache).cache).cache.card*probe+1)+
        ((step first cache).misses+(walk step rest (step first cache).cache).misses)*insertion
      simp only [Nat.add_mul]
      omega

theorem cost_bound (route : Route) (probe insertion fuel n : Nat) (cache : Finset Nat) :
    cost route probe insertion fuel n cache ≤
      (run route fuel n cache).reads*((run route fuel n cache).cache.card*probe+1)+
        (run route fuel n cache).misses*insertion := by
  induction fuel generalizing n cache with
  | zero => simp [cost,run,idle]
  | succ fuel ih =>
      by_cases hit : n ∈ cache
      · simp only [cost,run,ite_eq_left hit,Nat.add_zero,Nat.one_mul,Nat.zero_mul]
        exact Nat.le_refl _
      · have childrenCost := walk_cost_bound (run route fuel)
          (cost route probe insertion fuel) probe insertion (children route n)
          (fun index _ state => (run_accounting route fuel index state).retained)
          (fun index _ state => ih index state) cache
        have after := walk_accounting (fun key => True) (run route fuel)
          (children route n) (fun index _ state =>
            accounting_mono _ _ _ _ _ (run_accounting route fuel index state)
              (fun _ _ => True.intro)) cache
        have card1 := Finset.card_le_card after.retained
        have card2 := Finset.card_le_card
          (Finset.subset_insert n (walk (run route fuel) (children route n) cache).cache)
        have enlarge := Nat.mul_le_mul_left
          (walk (run route fuel) (children route n) cache).reads
          (Nat.add_le_add_right (Nat.mul_le_mul_right probe card2) 1)
        have initial := Nat.mul_le_mul_right probe (le_trans card1 card2)
        simp only [cost,run,ite_eq_right hit]
        change cache.card*probe+1+
            (walkCost (run route fuel) (cost route probe insertion fuel)
              (children route n) cache+insertion) ≤
          ((walk (run route fuel) (children route n) cache).reads+1)*
            ((insert n (walk (run route fuel) (children route n) cache).cache).card*probe+1)+
          ((walk (run route fuel) (children route n) cache).misses+1)*insertion
        simp only [Nat.add_mul,Nat.one_mul]
        omega

theorem logarithmic_cache_work (route : Route) (bits insertion fuel n : Nat)
    (cache : Finset Nat) :
    cost route (probeBudget bits) insertion fuel n cache ≤
      (63*(n.size+1)+1)*((cache.card+9*(n.size+1))*probeBudget bits+1)+
        9*(n.size+1)*insertion := by
  have work := cost_bound route (probeBudget bits) insertion fuel n cache
  have cells := final_cache_bound route fuel n cache
  have reads := reads_bound route fuel n cache
  have misses := misses_bound route fuel n cache
  have readWork := Nat.mul_le_mul reads
    (Nat.add_le_add_right (Nat.mul_le_mul_right (probeBudget bits) cells) 1)
  have insertWork := Nat.mul_le_mul_right insertion misses
  omega

def freePythonAccesses (report : Report) : Nat := report.reads+hits report

theorem python_free_accesses_exact (report : Report) (law : report.misses ≤ report.reads) :
    freePythonAccesses report+report.misses = 2*report.reads := by
  unfold freePythonAccesses hits
  omega

theorem python_free_accesses_bound (fuel n : Nat) (cache : Finset Nat) :
    freePythonAccesses (run .divisionFree fuel n cache) ≤ 126*(n.size+1)+2 := by
  have reads := reads_bound .divisionFree fuel n cache
  have lower := (run_accounting .divisionFree fuel n cache).readLower
  have exactCount := python_free_accesses_exact (run .divisionFree fuel n cache) lower
  omega

end Cryptopals.SchoofMemoLookupWork
