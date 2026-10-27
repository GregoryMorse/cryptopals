import SEASeriesInverseState

set_option autoImplicit false

/-! The accepted unit-inverse loop, with generated reached states and
complete work. Costs use only original input height and final capacity.
All integer recurrence and modular canonicality invariants are derived. -/
namespace Cryptopals.SEASeriesInverseLoop

open SEASeriesReductionWork SEASeriesInverseState SEASeriesStreams

structure Report where
  values : List Int
  work : Nat
  products : Nat
  steps : Nat

def run (context : Context) (input : List Int) : Nat→List Int→Report
  | 0,filled => ⟨filled,1,0,0⟩
  | rounds+1,filled =>
      let first := SEASeriesInverseStep.step context input filled
      let later := run context input rounds first.values
      ⟨later.values,first.work+later.work+3,first.products+later.products,later.steps+1⟩

def budget (context : Context) (inputBits capacity rounds : Nat) : Nat :=
  rounds*(SEASeriesInverseStep.budget context inputBits (filledBits context capacity inputBits) capacity+3)+1

def productSchedule (inputLength : Nat) : Nat→Nat→Nat
  | _,0 => 0
  | start,rounds+1 => min start (inputLength-1)+productSchedule inputLength (start+1) rounds

theorem length_exact (context : Context) (input filled : List Int) (rounds : Nat) :
    (run context input rounds filled).values.length=filled.length+rounds := by
  induction rounds generalizing filled with
  | zero => simp only [run,Nat.add_zero]
  | succ rounds ih =>
      rw [run]
      dsimp only
      rw [ih,SEASeriesInverseStep.output_length]
      omega

theorem valid_derived (context : Context) (input filled : List Int) (rounds : Nat) (valid : Valid context input filled) :
    Valid context input (run context input rounds filled).values := by
  induction rounds generalizing filled with
  | zero => exact valid
  | succ rounds ih => exact ih _ (step_valid context input filled valid)

theorem complete_cost (context : Context) (input filled : List Int) (inputBits capacity rounds : Nat)
    (valid : Valid context input filled) (bounded : Bounded input inputBits) (fits : filled.length+rounds≤capacity) :
    (run context input rounds filled).work≤budget context inputBits capacity rounds := by
  induction rounds generalizing filled with
  | zero => simp only [run,budget,Nat.zero_mul,Nat.zero_add,le_refl]
  | succ rounds ih =>
      have oldBits := derived_bounds context input filled inputBits capacity valid bounded (by omega)
      have first := SEASeriesInverseStep.complete_cost context input filled inputBits (filledBits context capacity inputBits) capacity
        bounded oldBits (by omega)
      have later := ih (SEASeriesInverseStep.step context input filled).values (step_valid context input filled valid)
        (by rw [SEASeriesInverseStep.output_length]; omega)
      simp only [run,budget,Nat.add_mul,Nat.one_mul] at *
      omega

theorem output_bounds (context : Context) (input filled : List Int) (inputBits capacity rounds : Nat)
    (valid : Valid context input filled) (bounded : Bounded input inputBits) (fits : filled.length+rounds≤capacity) :
    Bounded (run context input rounds filled).values (filledBits context capacity inputBits) :=
  derived_bounds context input _ inputBits capacity (valid_derived context input filled rounds valid) bounded
    (by rw [length_exact]; exact fits)

theorem steps_exact (context : Context) (input filled : List Int) (rounds : Nat) :
    (run context input rounds filled).steps=rounds := by
  induction rounds generalizing filled with
  | zero => rfl
  | succ rounds ih => simp only [run,ih]

theorem products_exact (context : Context) (input filled : List Int) (rounds : Nat) :
    (run context input rounds filled).products=productSchedule input.length filled.length rounds := by
  induction rounds generalizing filled with
  | zero => rfl
  | succ rounds ih =>
      simp only [run,productSchedule,SEASeriesInverseStep.product_count,ih,SEASeriesInverseStep.output_length]

theorem product_schedule_bound (inputLength start rounds capacity : Nat) (fits : start+rounds≤capacity) :
    productSchedule inputLength start rounds≤rounds*capacity := by
  induction rounds generalizing start with
  | zero => simp only [productSchedule,Nat.zero_mul,le_refl]
  | succ rounds ih =>
      have later := ih (start+1) (by omega)
      have now : min start (inputLength-1)≤capacity := (Nat.min_le_left _ _).trans (by omega)
      simp only [productSchedule,Nat.add_mul,Nat.one_mul]
      omega

theorem products_bound (context : Context) (input filled : List Int) (rounds capacity : Nat)
    (fits : filled.length+rounds≤capacity) : (run context input rounds filled).products≤rounds*capacity := by
  rw [products_exact]
  exact product_schedule_bound input.length filled.length rounds capacity fits

variable {R : Type*} [CommRing R]

theorem mapped_recurrence (f : Int→+*R) (context : Context)
    (preserves : ∀ value, f (normalize context value)=f value) (input filled : List Int) (rounds n : Nat)
    (old : filled.map f=SEAEtaPhase.collectInverseArray (stream f input) n) :
    (run context input rounds filled).values.map f=SEAEtaPhase.collectInverseArray (stream f input) (n+rounds) := by
  induction rounds generalizing filled n with
  | zero => simpa only [run,Nat.add_zero] using old
  | succ rounds ih =>
      have first := SEASeriesInverseStep.step_mapped f context preserves input filled
      rw [old] at first
      have next : (SEASeriesInverseStep.step context input filled).values.map f=
          SEAEtaPhase.collectInverseArray (stream f input) (n+1) := first
      have later := ih _ (n+1) next
      simpa only [run,Nat.add_assoc,Nat.add_comm,Nat.add_left_comm] using later

theorem initial_mapped (f : Int→+*R) (context : Context)
    (preserves : ∀ value, f (normalize context value)=f value) (input : List Int) (rounds : Nat) :
    (run context input rounds [1]).values.map f=SEAEtaPhase.collectInverseArray (stream f input) rounds := by
  have seed : ([1] : List Int).map f=SEAEtaPhase.collectInverseArray (stream f input) 0 := by
    simp only [List.map_singleton,map_one,SEAEtaPhase.collectInverseArray]
  simpa only [Nat.zero_add] using mapped_recurrence f context preserves input [1] rounds 0 seed

theorem integer_values (context : Context) (mode : context.modulus=none) (input : List Int) (rounds : Nat) :
    (run context input rounds [1]).values=SEAEtaPhase.collectInverseArray (fun i => input.getD i 0) rounds := by
  have same := initial_mapped (RingHom.id Int) context (integer_normalization context mode) input rounds
  change (run context input rounds [1]).values.map id=SEAEtaPhase.collectInverseArray (fun i => input.getD i 0) rounds at same
  simpa only [List.map_id] using same

theorem modular_values (context : Context) (p : Nat) (mode : context.modulus=some p) (input : List Int) (rounds : Nat) :
    (run context input rounds [1]).values.map (Int.castRingHom (ZMod p))=
      SEAEtaPhase.collectInverseArray (fun i => (input.getD i 0 : ZMod p)) rounds :=
  initial_mapped (Int.castRingHom (ZMod p)) context (modular_normalization context p mode) input rounds

theorem coefficient_exact (f : Int→+*R) (context : Context)
    (preserves : ∀ value, f (normalize context value)=f value) (input : List Int) (rounds n : Nat)
    (inside : n<rounds+1) :
    stream f (run context input rounds [1]).values n=SEAEtaPhase.inverseUnitCoefficient (stream f input) n := by
  have same := initial_mapped f context preserves input rounds
  rw [SEAEtaPhase.inverse_array_matches_coefficients] at same
  have cell := congrArg (fun values : List R => values.getD n 0) same
  rw [mapped_getD,List.getD_eq_getElem _ (0 : R) (by rw [List.length_ofFn]; exact inside),List.getElem_ofFn] at cell
  exact cell

end Cryptopals.SEASeriesInverseLoop
