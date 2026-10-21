import SchoofIntBridge
import SchoofElementaryBound

/-! Manual CRT postprocessing of a finite collected residue prefix.
Input records contain only auxiliary moduli and observed residues. The
program computes every inverse, checks residue ranges and CRT width,
centers the trace and checks the final interval. Correct scan residues,
distinct auxiliary primes and the outer auxiliary-prime stopping loop
remain explicit mathematical obligations. -/
namespace Cryptopals.SchoofSourceCRT

open Cryptopals.SchoofIntBridge
open Cryptopals.SchoofTraceCRT

structure Residue where
  ell : Nat
  value : Nat

def instructions : List Residue → Nat → Option (List TraceInstruction)
  | [], _ => some []
  | step :: rest, modulus =>
      if step.value < step.ell then do
        let inverse ← manualInverseInt step.ell modulus
        let tail ← instructions rest (modulus * step.ell)
        some (⟨step.ell, step.value, inverse⟩ :: tail)
      else none

def ValidResidues (actual : Int) : List Residue → Nat → Prop
  | [], _ => True
  | step :: rest, modulus =>
      Nat.Prime step.ell ∧ modulus.Coprime step.ell ∧ step.value < step.ell ∧
        actual % (step.ell : Int) = step.value ∧ ValidResidues actual rest (modulus * step.ell)

/-- No inverse-correctness premise is supplied: it is derived from the
manual extended-Euclid program at every reached instruction. -/
theorem instructions_correct (actual : Int) (steps : List Residue) (modulus : Nat)
    (valid : ValidResidues actual steps modulus) :
    ∃ output, instructions steps modulus = some output ∧
      (∀ trace, ValidInstructions actual output (trace, modulus)) ∧
        output.map TraceInstruction.ell = (steps.map Residue.ell).map (fun (n : Nat) => (n : Int)) := by
  induction steps generalizing modulus with
  | nil => exact ⟨[], rfl, fun _ => trivial, rfl⟩
  | cons step rest ih =>
      obtain ⟨prime, coprime, inRange, residueCorrect, restValid⟩ := valid
      let : Fact (Nat.Prime step.ell) := ⟨prime⟩
      have nonzero : ((modulus : Int) : ZMod step.ell) ≠ 0 := by
        simpa only [Int.cast_natCast] using
          (isUnit_iff_ne_zero.mp ((ZMod.isUnit_iff_coprime modulus step.ell).mpr coprime))
      obtain ⟨inverse, inverseReturned, inverseLaw⟩ := manualInverseInt_correct step.ell modulus nonzero
      have law : (modulus : Int) * inverse ≡ 1 [ZMOD (step.ell : Int)] := by
        apply (ZMod.intCast_eq_intCast_iff _ _ step.ell).mp
        simpa only [Int.cast_mul, Int.cast_one] using inverseLaw
      obtain ⟨tail, tailReturned, tailValid, tailModuli⟩ := ih (modulus * step.ell) restValid
      refine ⟨⟨step.ell, step.value, inverse⟩ :: tail, ?_, ?_, ?_⟩
      · simp [instructions, inRange, inverseReturned, tailReturned]
      · intro trace
        refine ⟨?_, ?_, ?_, law, ?_⟩
        · change (0 : Int) < (step.ell : Int)
          exact_mod_cast prime.pos
        · simpa only [Int.natAbs_natCast] using coprime
        · change actual % (step.ell : Int) = (step.value : Int) % (step.ell : Int)
          rw [residueCorrect]
          exact (Int.emod_eq_of_lt (by omega) (by exact_mod_cast inRange)).symm
        · simpa only [Nat.cast_mul] using tailValid
            (crtStep trace modulus step.ell step.value inverse)
      · simpa only [List.map_cons] using congrArg (fun values => (step.ell : Int) :: values) tailModuli

private theorem accumulate_modulus (steps : List TraceInstruction) (trace modulus : Int) :
    (accumulate steps (trace, modulus)).2 = modulus * (steps.map TraceInstruction.ell).prod := by
  induction steps generalizing trace modulus with
  | nil => simp [accumulate]
  | cons step rest ih =>
      simp only [accumulate, ih, List.map_cons, List.prod_cons]
      ring

def recover (steps : List Residue) (stopBound checkBound : Nat) : Option Int := do
  let program ← instructions steps 1
  let state := accumulate program (0, 1)
  if 2 * stopBound < state.2.toNat then
    let trace := centeredTrace state.1.toNat state.2.toNat stopBound
    if trace.natAbs ≤ checkBound then some trace else none
  else none

theorem recover_bounded_trace (actual : Int) (steps : List Residue) (stopBound checkBound : Nat)
    (valid : ValidResidues actual steps 1)
    (wide : 2 * stopBound < (steps.map Residue.ell).prod)
    (lower : -(stopBound : Int) ≤ actual) (upper : actual ≤ stopBound)
    (accepted : actual.natAbs ≤ checkBound) :
    recover steps stopBound checkBound = some actual := by
  obtain ⟨program, returned, programValid, moduli⟩ := instructions_correct actual steps 1 valid
  have product : (accumulate program (0, 1)).2 = ((steps.map Residue.ell).prod : Nat) := by
    rw [accumulate_modulus, moduli, one_mul]
    exact (steps.map Residue.ell).prod_hom (Nat.castRingHom Int)
  have wide' : 2 * stopBound < (accumulate program (0, 1)).2.toNat := by
    simpa only [product, Int.toNat_natCast] using wide
  have correct := accumulated_trace_recovers_actual actual program stopBound (programValid 0) wide' lower upper
  simp only [recover, returned]
  change (if 2 * stopBound < (accumulate program (0, 1)).2.toNat then
    if (centeredTrace (accumulate program (0, 1)).1.toNat
      (accumulate program (0, 1)).2.toNat stopBound).natAbs ≤ checkBound then
      some (centeredTrace (accumulate program (0, 1)).1.toNat
        (accumulate program (0, 1)).2.toNat stopBound) else none else none) = some actual
  rw [ite_eq_left wide', correct, ite_eq_left accepted]

/-- End-to-end manual CRT/cardinality composition on the elementary
interval. This does not assume a proposed cardinality or a list of
correct inverse witnesses, and does not need Hasse's bound. It still
requires the observed scan residues to describe the actual curve trace. -/
theorem recover_curve_order (p : Nat) [Fact (Nat.Prime p)] (a b : Int)
    [(QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).IsElliptic]
    (largeField : 3 < p) (steps : List Residue)
    (valid : ValidResidues ((p : Int) + 1 - Nat.card
      (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point) steps 1)
    (wide : 2 * p < (steps.map Residue.ell).prod) :
    (recover steps p p).map (fun trace => (p : Int) + 1 - trace) =
      some (Nat.card (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point : Int) := by
  have characteristic : ringChar (ZMod p) ≠ 2 := by
    rw [ZMod.ringChar_zmod_n]
    omega
  have bounds := SchoofElementaryBound.shortCurve_elementary_trace_bounds
    (a : ZMod p) (b : ZMod p) characteristic
  simp only [ZMod.card] at bounds
  have absolute : ((p : Int) + 1 - Nat.card
      (QuadraticTwistCount.shortCurve (a : ZMod p) (b : ZMod p)).Point).natAbs ≤ p := by
    omega
  rw [recover_bounded_trace _ steps p p valid wide bounds.1 bounds.2 absolute]
  simp only [Option.map_some]
  congr 1
  omega

end Cryptopals.SchoofSourceCRT
