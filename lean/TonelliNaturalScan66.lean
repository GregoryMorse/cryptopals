import TonelliRepeatedSquare66
import TonelliIntegerStep66

set_option autoImplicit false

namespace Cryptopals.TonelliNaturalScan66

open Cryptopals.TonelliRepeatedSquare66 Cryptopals.TonelliIntegerStep66

/-- A canonical integer representative is one exactly when its field value
    is one. This connects the integer `while square != 1` guard to the field
    loop guard. -/
theorem cast_one_iff (p : Nat) [Fact p.Prime]
    (square : Nat) (bound : square < p) :
    (square : ZMod p) = 1 ↔ square = 1 := by
  have oneBelow : 1 < p := (Fact.out : p.Prime).one_lt
  constructor
  · intro equal
    have values := congrArg ZMod.val equal
    simpa only [ZMod.val_natCast_of_lt bound,
      ZMod.val_one_eq_one_mod, Nat.mod_eq_of_lt oneBelow] using values
  · intro equal
    simp [equal]

/-- Exact integer repeated-squaring loop of the Python and C# routines. -/
def scanAuxNat (p square index fuel : Nat) : Nat × Nat :=
  match fuel with
  | 0 => (index, square)
  | fuel + 1 =>
      if square = 1 then (index, square)
      else scanAuxNat p (square * square % p) (index + 1) fuel

def scanIndexNat (p residue exponent : Nat) : Nat × Nat :=
  scanAuxNat p residue 0 exponent

def castPair (p : Nat) (result : Nat × Nat) : Nat × ZMod p :=
  (result.1, result.2)

/-- Every integer scan state maps to the field scan state. The returned
    integer square remains below the modulus, permitting guard equivalence
    throughout the recursion. -/
theorem scanAuxNat_refines (p : Nat) [Fact p.Prime]
    (square index fuel : Nat) (bound : square < p) :
    castPair p (scanAuxNat p square index fuel) =
        scanAux (square : ZMod p) index fuel ∧
      (scanAuxNat p square index fuel).2 < p := by
  induction fuel generalizing square index with
  | zero =>
      exact ⟨by rfl, by simpa [scanAuxNat] using bound⟩
  | succ fuel ih =>
      by_cases one : square = 1
      · constructor
        · simp [scanAuxNat, scanAux, one, castPair]
        · simpa [scanAuxNat, one] using bound
      · have fieldNotOne : (square : ZMod p) ≠ 1 := by
          intro fieldOne
          exact one ((cast_one_iff p square bound).mp fieldOne)
        have nextBound : square * square % p < p :=
          (integer_scan_square_refines p square).2
        have nextCast : ((square * square % p : Nat) : ZMod p) =
            (square : ZMod p) * (square : ZMod p) := by
          simpa only [pow_two] using
            (integer_scan_square_refines p square).1
        obtain ⟨stepCast, stepBound⟩ :=
          ih (square * square % p) (index + 1) nextBound
        constructor
        · simpa only [scanAuxNat, scanAux, one,
            fieldNotOne, ite_false, nextCast] using stepCast
        · simpa only [scanAuxNat, one, ite_false] using stepBound

theorem scanIndexNat_refines (p : Nat) [Fact p.Prime]
    (residue exponent : Nat) (bound : residue < p) :
    castPair p (scanIndexNat p residue exponent) =
        scanIndex (residue : ZMod p) exponent ∧
      (scanIndexNat p residue exponent).2 < p := by
  exact scanAuxNat_refines p residue 0 exponent bound

/-- Under the Tonelli residue invariant, the integer loop reaches one
    before its exponent guard fires and returns the first such index. -/
theorem scanIndexNat_first (p : Nat) [Fact p.Prime]
    (residue exponent : Nat) (bound : residue < p)
    (notDone : residue ≠ 1)
    (residueBound : (residue : ZMod p) ^ (2 ^ (exponent - 1)) = 1) :
    ∃ found : Nat,
      scanIndexNat p residue exponent = (found, 1) ∧
      0 < found ∧ found < exponent ∧
      (residue : ZMod p) ^ (2 ^ found) = 1 ∧
      ∀ earlier < found,
        (residue : ZMod p) ^ (2 ^ earlier) ≠ 1 := by
  have fieldNotDone : (residue : ZMod p) ≠ 1 := by
    intro equal
    exact notDone ((cast_one_iff p residue bound).mp equal)
  obtain ⟨found, fieldScan, positive, below, atFound, least⟩ :=
    scanIndex_first (residue : ZMod p) exponent fieldNotDone residueBound
  obtain ⟨castScan, finalBound⟩ :=
    scanIndexNat_refines p residue exponent bound
  let natural := scanIndexNat p residue exponent
  have pairCast : castPair p natural = (found, (1 : ZMod p)) :=
    castScan.trans fieldScan
  have indexEq : natural.1 = found := congrArg Prod.fst pairCast
  have squareCast : (natural.2 : ZMod p) = 1 :=
    congrArg Prod.snd pairCast
  have squareOne : natural.2 = 1 :=
    (cast_one_iff p natural.2 finalBound).mp squareCast
  have naturalScan : natural = (found, 1) :=
    Prod.ext indexEq squareOne
  exact ⟨found, naturalScan, positive, below, atFound, least⟩

end Cryptopals.TonelliNaturalScan66
