import Mathlib.Algebra.Group.Defs
import Mathlib.GroupTheory.OrderOfElement
import Std
import P256Assembly

/-! Negative fault results exclude the targeted branch with certainty. -/
namespace Cryptopals.FaultOracle

def traceStep (coefficient : Nat) (bit : Bool) : List (Nat × Nat) :=
  [(coefficient, coefficient)] ++
    if bit then [(2 * coefficient, 1)] else []

theorem no_fault_excludes_triggered_branch (actual targeted : Bool)
    (triggerIff : actual = targeted → False) : actual ≠ targeted := triggerIff

theorem other_bool_after_exclusion (actual targeted : Bool)
    (different : actual ≠ targeted) : actual = !targeted := by
  cases actual <;> cases targeted <;> simp_all

def trace (scalar bits : Nat) : List (Nat × Nat) :=
  let indices := (List.range (bits - 1)).reverse
  (indices.foldl (fun state index =>
    let coefficient := state.1
    let bit := scalar.testBit index
    (if bit then 2 * coefficient + 1 else 2*coefficient,
      state.2 ++ traceStep coefficient bit)) (1, [])).2

theorem trace_58 : trace 58 6 =
    [(1,1),(2,1),(3,3),(6,1),(7,7),(14,14),(28,1),(29,29)] := by decide

theorem trace_62 : trace 62 6 =
    [(1,1),(2,1),(3,3),(6,1),(7,7),(14,1),(15,15),(30,1),(31,31)] := by decide

section ExecutableFaultOracle

variable {G : Type} [AddCommGroup G]

/-- One double-and-add update, with the branch selected by the secret bit. -/
def advance (base accumulator : G) (bit : Bool) : G :=
  accumulator + accumulator + (if bit then base else 0)

/-- The victim's Boolean observation: every executed doubling and conditional
    addition must avoid the deterministic carry fault. -/
def oracle (fault : G → G → Bool) (base : G) (accumulator : G) :
    List Bool → Bool
  | [] => true
  | bit :: rest =>
      if fault accumulator accumulator then false
      else if bit && fault (accumulator + accumulator) base then false
      else oracle fault base (advance base accumulator bit) rest

/-- Reconstruct the group state after a known bit prefix. -/
def afterPrefix (base accumulator : G) (bits : List Bool) : G :=
  bits.foldl (advance base) accumulator

theorem oracle_append (fault : G → G → Bool) (base accumulator : G)
    (known suffix : List Bool) :
    oracle fault base accumulator (known ++ suffix) =
      (oracle fault base accumulator known &&
        oracle fault base (afterPrefix base accumulator known) suffix) := by
  induction known generalizing accumulator with
  | nil => simp [oracle, afterPrefix]
  | cons bit rest ih =>
      cases bit <;>
      cases doubled : fault accumulator accumulator <;>
      cases added : fault (accumulator + accumulator) base <;>
        simp [oracle, afterPrefix, doubled, added, ih]

/-- A successful full observation rules out a fault in the doubling that
    follows the current bit. The final bit has no such next doubling. -/
theorem no_fault_excludes_next_doubling
    (fault : G → G → Bool) (base accumulator : G)
    (actual : Bool) (next : Bool) (later : List Bool)
    (clear : oracle fault base accumulator (actual :: next :: later) = true) :
    fault (advance base accumulator actual)
      (advance base accumulator actual) = false := by
  cases first : fault accumulator accumulator <;>
  cases second : actual && fault (accumulator + accumulator) base <;>
  cases third : fault (advance base accumulator actual)
      (advance base accumulator actual) <;>
    simp_all [oracle]

/-- When precisely one candidate branch faults at the *next* doubling, a
    no-fault response excludes it even if later operations remain. -/
theorem no_fault_recovers_bit
    (fault : G → G → Bool) (base accumulator : G)
    (actual targeted next : Bool) (later : List Bool)
    (target_faults : fault (advance base accumulator targeted)
      (advance base accumulator targeted) = true)
    (clear : oracle fault base accumulator (actual :: next :: later) = true) :
    actual = !targeted := by
  have actual_safe := no_fault_excludes_next_doubling
    fault base accumulator actual next later clear
  have different : actual ≠ targeted := by
    intro equal
    rw [equal, target_faults] at actual_safe
    contradiction
  exact other_bool_after_exclusion actual targeted different

/-- The group state used by the next query is the scalar encoded by the
    already-processed bits, starting from the known leading one. -/
def coefficient (start : Nat) (bits : List Bool) : Nat :=
  bits.foldl (fun value bit => 2 * value + if bit then 1 else 0) start

theorem advance_nsmul (base : G) (value : Nat) (bit : Bool) :
    advance base (value • base) bit =
      (2 * value + if bit then 1 else 0) • base := by
  have doubled : 2 * value = value + value := by omega
  cases bit <;> simp [advance, doubled, add_nsmul, one_nsmul]

theorem afterPrefix_nsmul (base : G) (start : Nat) (bits : List Bool) :
    afterPrefix base (start • base) bits =
      coefficient start bits • base := by
  induction bits generalizing start with
  | nil => rfl
  | cons bit rest ih =>
      simp only [afterPrefix, coefficient, List.foldl_cons]
      rw [advance_nsmul]
      change afterPrefix base _ rest = coefficient _ rest • base
      exact ih _

/-- The coefficient trace is executable without evaluating group operations. -/
def coefficientOracle (fault : Nat → Nat → Bool) (value : Nat) :
    List Bool → Bool
  | [] => true
  | bit :: rest =>
      if fault value value then false
      else if bit && fault (2 * value) 1 then false
      else coefficientOracle fault
        (2 * value + if bit then 1 else 0) rest

/-- The exact sequence of doubling and optional addition operands. -/
def operationTrace (value : Nat) : List Bool → List (Nat × Nat)
  | [] => []
  | bit :: rest =>
      traceStep value bit ++
        operationTrace (2 * value + if bit then 1 else 0) rest

theorem operationTrace_58 :
    operationTrace 1 ((List.range 5).reverse.map (Nat.testBit 58)) =
      [(1,1),(2,1),(3,3),(6,1),(7,7),(14,14),(28,1),(29,29)] := by
  decide

theorem operationTrace_62 :
    operationTrace 1 ((List.range 5).reverse.map (Nat.testBit 62)) =
      [(1,1),(2,1),(3,3),(6,1),(7,7),(14,1),(15,15),(30,1),(31,31)] := by
  decide

/-- An oracle accepts precisely when none of its actual operations faults. -/
def noFaultOnTrace (fault : Nat → Nat → Bool)
    (operations : List (Nat × Nat)) : Bool :=
  operations.all (fun pair => !fault pair.1 pair.2)

theorem coefficientOracle_eq_trace
    (fault : Nat → Nat → Bool) (value : Nat) (bits : List Bool) :
    coefficientOracle fault value bits =
      noFaultOnTrace fault (operationTrace value bits) := by
  induction bits generalizing value with
  | nil => rfl
  | cons bit rest ih =>
      cases bit <;>
        simp [coefficientOracle, operationTrace, traceStep,
          noFaultOnTrace, ih]

def faultOnCoefficients (fault : G → G → Bool) (base : G)
    (left right : Nat) : Bool := fault (left • base) (right • base)

/-- The actual group-operation oracle and the coefficient-level oracle make
    the same observation for every base point, fault predicate, and bit list. -/
theorem oracle_eq_coefficientOracle
    (fault : G → G → Bool) (base : G) (value : Nat)
    (bits : List Bool) :
    oracle fault base (value • base) bits =
      coefficientOracle (faultOnCoefficients fault base) value bits := by
  induction bits generalizing value with
  | nil => rfl
  | cons bit rest ih =>
      have doubled : (value • base) + (value • base) =
          (2 * value) • base := by
        have h : 2 * value = value + value := by omega
        rw [h, add_nsmul]
      cases bit <;>
        simp [oracle, coefficientOracle, faultOnCoefficients,
          doubled, advance_nsmul, ih, one_nsmul]

theorem groupOracle_eq_trace
    (fault : G → G → Bool) (base : G) (value : Nat)
    (bits : List Bool) :
    oracle fault base (value • base) bits =
      noFaultOnTrace (faultOnCoefficients fault base)
        (operationTrace value bits) := by
  exact (oracle_eq_coefficientOracle fault base value bits).trans
    (coefficientOracle_eq_trace _ value bits)

/-- The actual victim run can begin with any already-recovered prefix: the
    attack's local branch test uses exactly the corresponding group state. -/
theorem no_fault_recovers_bit_after_prefix
    (fault : G → G → Bool) (base : G)
    (known : List Bool) (actual targeted next : Bool)
    (later : List Bool)
    (target_faults :
      fault (advance base (afterPrefix base base known) targeted)
        (advance base (afterPrefix base base known) targeted) = true)
    (clear : oracle fault base base
      (known ++ actual :: next :: later) = true) :
    actual = !targeted := by
  rw [oracle_append] at clear
  have local_run : oracle fault base (afterPrefix base base known)
      (actual :: next :: later) = true := by
    cases h : oracle fault base (afterPrefix base base known)
        (actual :: next :: later) <;> simp_all
  exact no_fault_recovers_bit fault base _ actual targeted next later
    target_faults local_run

/-- The attack's final bit has no subsequent doubling to target. Resolve it
    against the independently known public point instead. -/
def finalBitFromPublic [DecidableEq G]
    (base : G) (known : Nat) (publicPoint : G) : Option Bool :=
  if (2 * known) • base = publicPoint then some false
  else if (2 * known + 1) • base = publicPoint then some true
  else none

theorem final_candidates_distinct (base : G) (known : Nat)
    (nonzero : base ≠ 0) :
    (2 * known) • base ≠ (2 * known + 1) • base := by
  intro equal
  have successor : (2 * known + 1) • base =
      (2 * known) • base + base := by
    rw [add_nsmul]
    simp [one_nsmul]
  rw [successor] at equal
  have cancellation : (2 * known) • base + 0 =
      (2 * known) • base + base := by simpa using equal
  exact nonzero (add_left_cancel cancellation).symm

theorem finalBitFromPublic_correct [DecidableEq G]
    (base : G) (known : Nat) (bit : Bool)
    (nonzero : base ≠ 0) :
    finalBitFromPublic base known
      ((2 * known + if bit then 1 else 0) • base) = some bit := by
  cases bit with
  | false => simp [finalBitFromPublic]
  | true =>
      have distinct := final_candidates_distinct base known nonzero
      simp [finalBitFromPublic, distinct]

/-- The host's canonical-scalar guard makes the final public-point check
injective over the victim's scalar range, rather than merely modulo the
base point's order. -/
theorem canonical_public_scalar_unique (base : G) (order secret candidate : Nat)
    (exactOrder : addOrderOf base = order)
    (secretBound : secret < order) (candidateBound : candidate < order)
    (samePublic : secret • base = candidate • base) :
    secret = candidate := by
  apply nsmul_injOn_Iio_addOrderOf (x := base)
    (by simpa [exactOrder] using secretBound)
    (by simpa [exactOrder] using candidateBound)
  exact samePublic

end ExecutableFaultOracle

def run : IO Unit := IO.println "66: group fault oracle, coefficient trace, no-fault inference, and final bit proved"
end Cryptopals.FaultOracle
