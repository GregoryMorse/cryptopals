import RabinWitnessGCDWork63
import GF128WordMonicGCDBitWork63

set_option autoImplicit false
set_option Elab.async false

namespace Cryptopals.RabinWitnessBitWork63

open GF128WordPolynomial GF128WordDivision
open GF128WordTraceLength63 RabinWitnessGCDWork63
open GF128WordMonicGCDBitWork63

abbrev Word := GF128Bit.Word

/-- Use the same cached witness inputs as the source, charging both manual
Euclidean polynomial divisions and final monic normalization. -/
def witnessBitWork {modulus : List Word} {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) :=
  monicGcdWithBitWork modulus
    (addWords (RabinCached63.step state).cached
      (RabinCached63.initial modulus nonempty).cached)

theorem witness_bit_result {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty) :
    (witnessBitWork state).result =
      RabinCached63.witness (RabinCached63.step state) := by
  exact monic_gcd_bit_result modulus
    (addWords (RabinCached63.step state).cached
      (RabinCached63.initial modulus nonempty).cached)

def witnessBitCap (width : Nat) : Nat :=
  width * (width * ((width + 514) * BitCap)) +
    (width + 256) * BitCap

theorem witness_bit_charge_le {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (state : RabinCached63.State modulus nonempty)
    (width : Nat) (modulusBound : modulus.length ≤ width) :
    (witnessBitWork state).bitCharge ≤ witnessBitCap width := by
  have nextBound := step_cached_length_le state
  have initialBound := initial_cached_length_le modulus nonempty
  have sumBound := addWords_length_le_max
    (RabinCached63.step state).cached
    (RabinCached63.initial modulus nonempty).cached
  have rightBound :
      (addWords (RabinCached63.step state).cached
        (RabinCached63.initial modulus nonempty).cached).length ≤ width := by
    omega
  exact monic_gcd_bit_charge_le_width modulus
    (addWords (RabinCached63.step state).cached
      (RabinCached63.initial modulus nonempty).cached)
    width modulusBound rightBound

/-- Source-shaped early-stop recurrence, counting only selected witness GCDs. -/
def gcdBitsRun {modulus : List Word} {nonempty : trimWords modulus ≠ []} :
    Nat → RabinCached63.State modulus nonempty → List Nat → Nat
  | 0, _, _ => 0
  | rounds + 1, state, targets =>
      let next := RabinCached63.step state
      let current := if next.index ∈ targets then (witnessBitWork state).bitCharge else 0
      if next.index ∈ targets ∧ RabinCached63.witness next ≠ [1] then current
      else current + gcdBitsRun rounds next targets

theorem gcd_bits_run_le_counted_gcds {modulus : List Word}
    {nonempty : trimWords modulus ≠ []}
    (rounds : Nat) (state : RabinCached63.State modulus nonempty)
    (targets : List Nat) (width : Nat)
    (modulusBound : modulus.length ≤ width) :
    gcdBitsRun rounds state targets ≤
      (RabinSource63.counted rounds state targets).gcds *
        witnessBitCap width := by
  induction rounds generalizing state with
  | zero => simp [gcdBitsRun, RabinSource63.counted]
  | succ rounds ih =>
      have head := witness_bit_charge_le state width modulusBound
      have tail := ih (RabinCached63.step state)
      by_cases member : (RabinCached63.step state).index ∈ targets
      · by_cases unit :
          RabinCached63.witness (RabinCached63.step state) = [1]
        · simp [gcdBitsRun, RabinSource63.counted, member, unit]
          nlinarith
        · have rejected :
            (RabinCached63.step state).index ∈ targets ∧
              RabinCached63.witness (RabinCached63.step state) ≠ [1] :=
            ⟨member, unit⟩
          simpa only [gcdBitsRun, RabinSource63.counted,
            ite_eq_left member, ite_eq_left rejected, Nat.one_mul] using head
      · simp only [gcdBitsRun, RabinSource63.counted]
        simp [member]
        exact tail

end Cryptopals.RabinWitnessBitWork63
